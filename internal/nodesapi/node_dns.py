import base64
import errno
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import struct
import threading
import time
import urllib.parse

NAME = "example.com."


def failure(exc):
    if isinstance(exc, socket.gaierror) and exc.errno == socket.EAI_NONAME:
        return "not_found"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EAFNOSUPPORT,
                     errno.EADDRNOTAVAIL):
        return "no_route"
    if exc.errno == errno.ECONNREFUSED:
        return "refused"
    return "error"


def elapsed(start):
    return int(1000 * (time.monotonic() - start))


def system_lookup(report):
    start = time.monotonic()
    try:
        rows = socket.getaddrinfo(NAME, None, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(row[4][0] for row in rows))
        result = {"status": "ok" if addresses else "empty", "answers": addresses[:32]}
    except OSError as exc:
        result = {"status": failure(exc)}
    result["ms"] = elapsed(start)
    report["system"] = result


def address(value):
    if not isinstance(value, str) or '%' in value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.is_multicast or ip.is_unspecified or getattr(ip, 'ipv4_mapped', None):
        return None
    return str(ip)


def nameservers(path):
    hosts, limited = [], False
    try:
        with open(path, 'rb') as f:
            raw = f.read(65537)
        if len(raw) > 65536:
            return [], True
        for line in raw.splitlines():
            fields = line.split()
            if fields[:1] == [b'nameserver']:
                ip = address(fields[1].decode('ascii', 'replace')) if len(fields) > 1 else None
                if ip and len(hosts) < 3:
                    hosts.append(ip)
                else:
                    limited = True
    except OSError:
        limited = True
    return hosts, limited or not hosts


def endpoint(item):
    value = item.get('address') if isinstance(item, dict) else item
    port = item.get('port') if isinstance(item, dict) else None
    if not isinstance(value, str) or not value.isascii() or not value.isprintable():
        return None, ()
    ip = address(value)
    if ip:
        return ip, ('udp', 'tcp') if port in (None, 53) else ()
    try:
        u = urllib.parse.urlsplit(value if '://' in value else '//' + value)
        ip = address(u.hostname)
        # Unknown domains are inventory only, without credentials, path or query.
        host = ip
        if not host and u.hostname and len(u.hostname) <= 249 and re.fullmatch(
                r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', u.hostname):
            host = u.hostname
        if not host or u.username is not None or '?' in value or '#' in value or u.netloc.endswith(':'):
            return host, ()
        if ip and u.scheme in ('tcp', 'tcp+local') and not u.path:
            return ip, ('tcp',) if u.port in (None, 53) and port in (None, 53) else ()
        # Only known TLS identities, standard ports and a fixed DoH path. No URL
        # from disk becomes an HTTP request, proxy target, redirect or lookup.
        if host in PROVIDERS:
            if u.scheme in ('https', 'https+local') and u.path == '/dns-query':
                return host, ('doh',) if u.port in (None, 443) and port in (None, 443) else ()
            if u.scheme in ('tls', 'dot') and not u.path:
                return host, ('dot',) if u.port in (None, 853) and port in (None, 853) else ()
        return host, ()
    except ValueError:
        return None, ()


def xray():
    try:
        fd = os.open('/usr/local/etc/xray/config.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return [], True
            raw = f.read((4 << 20) + 1)
        if len(raw) <= 4 << 20:
            servers = json.loads(raw)['dns']['servers']
            if isinstance(servers, list):
                return [endpoint(s) for s in servers[:6]], len(servers) > 6 or not servers
    except (OSError, KeyError, ValueError, TypeError, RecursionError):
        pass
    return [], True


def receive(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        block = sock.recv(size - len(data))
        if not block:
            raise ValueError()
        data.extend(block)
    return bytes(data)


def exchange(sock, network, query, deadline):
    if network == 'udp':
        sock.send(query)
        return sock.recv(4097)
    sock.sendall(struct.pack('!H', len(query)) + query)
    size, = struct.unpack('!H', receive(sock, 2, deadline))
    if size > 4096:
        raise ValueError()
    return receive(sock, size, deadline)


def secure_exchange(sock, host, network, query, deadline):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with context.wrap_socket(sock, server_hostname=host) as tls:
        tls.settimeout(max(0.001, deadline - time.monotonic()))
        if network == 'dot':
            return exchange(tls, network, query, deadline)
        authority = '[' + host + ']' if ':' in host else host
        header = ('POST /dns-query HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n'
                  'Accept: application/dns-message\r\nContent-Type: application/dns-message\r\n'
                  'Content-Length: %d\r\n\r\n') % (authority, len(query))
        tls.sendall(header.encode('ascii') + query)
        with http.client.HTTPResponse(tls) as response:
            response.begin()
            if response.status != 200 or response.headers.get_content_type() != 'application/dns-message':
                raise ValueError()
            data = response.read(4097)
            if response.length:
                raise ValueError()
            return data


def probe(row, host):
    start = time.monotonic()
    try:
        kind = socket.SOCK_DGRAM if row['network'] == 'udp' else socket.SOCK_STREAM
        family = socket.AF_INET6 if ':' in row['server'] else socket.AF_INET
        typ = 1 if row['type'] == 'A' else 28
        query = (os.urandom(2) + struct.pack('!5H', 0x100, 1, 0, 0, 0)
                 + b'\x07example\x03com\0' + struct.pack('!HH', typ, 1))
        with socket.socket(family, kind) as sock:
            sock.settimeout(2)
            network = row['network']
            sock.connect((row['server'], {'doh': 443, 'dot': 853}.get(network, 53)))
            if network in ('doh', 'dot'):
                reply = secure_exchange(sock, host, network, query, start + 2)
            else:
                reply = exchange(sock, network, query, start + 2)
        if len(reply) > 4096 or len(reply) < 12 or reply[:2] != query[:2]:
            raise ValueError()
        # Only the panel parses DNS messages; never install a parser on the node.
        row['packet'] = base64.b64encode(reply).decode('ascii')
    except ssl.SSLError:
        row['status'] = 'tls'
    except OSError as exc:
        row['status'] = failure(exc)
    except (ValueError, http.client.HTTPException):
        row['status'] = 'invalid'
    row['ms'] = elapsed(start)


def main():
    report = {"checked_at": int(time.time())}
    # NSS may outlive the diagnostic budget. Don't mistake that for a failed SSH call.
    system = {}
    lookup = threading.Thread(target=system_lookup, args=(system,), daemon=True)
    start = time.monotonic()
    lookup.start()
    hosts, report['limited'] = nameservers('/etc/resolv.conf')
    report['stub'] = any(ip in ('127.0.0.53', '127.0.0.54') for ip in hosts)
    if report['stub'] and os.path.realpath('/etc/resolv.conf') == '/run/systemd/resolve/stub-resolv.conf':
        report['upstream'], _ = nameservers('/run/systemd/resolve/resolv.conf')
    entries, limited = xray()
    report['xray_disk'] = [host for host, _ in entries if host]
    report['xray_limited'] = limited or any(not nets for _, nets in entries)
    workers = []
    for key, plans in [('checks', [(ip, ('udp', 'tcp')) for ip in hosts]), ('xray_checks', entries)]:
        report[key] = []
        for host, nets in plans:
            ip = PROVIDERS.get(host, host)
            for network in nets:
                for typ in ('A', 'AAAA'):
                    row = {'server': ip, 'network': network, 'type': typ}
                    worker = threading.Thread(target=probe, args=(row, host), daemon=True)
                    worker.start()
                    workers.append((worker, row, key))
    for worker, row, key in workers:
        worker.join(max(0, 4 - (time.monotonic() - start)))
        if worker.is_alive():
            # A late TLS response must not overwrite an already reported timeout.
            row = {k: row[k] for k in ('server', 'network', 'type')}
            row.update(status='timeout', ms=elapsed(start))
        report[key].append(row)
    lookup.join(max(0, 11 - (time.monotonic() - start)))
    report['system'] = system.get('system', {'status': 'timeout', 'ms': elapsed(start)})
    print(json.dumps(report, separators=(",", ":")))


main()