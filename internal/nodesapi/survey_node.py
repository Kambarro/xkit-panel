"""One SSH-owned measurement. No service manager, config files or persistent firewall rules."""
import ctypes
import datetime
import errno
import fcntl
import gzip
import hashlib
import tempfile
import ipaddress
import json
import os
import re
import secrets
import select
import signal
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer


def stop(*_):
    raise SystemExit(1)


def rule(tool, op, args):
    subprocess.run([tool, '-w', '2', op, 'INPUT', *args], check=True, timeout=4,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Payload(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path != '/' + nonce:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(size))
        self.send_header('X-Probe', nonce)
        self.end_headers()
        for _ in range(size // len(block)):
            self.wfile.write(block)


def private_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def lock_cache(directory):
    fcntl.flock(directory, fcntl.LOCK_EX)
    info = os.fstat(directory)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe directory')
    # Writers create and rename token_hex(16) files under this same lock.
    for name in os.listdir(directory):
        if re.fullmatch('[0-9a-f]{32}', name) and private_file(
                os.stat(name, dir_fd=directory, follow_symlinks=False)):
            os.unlink(name, dir_fd=directory)


def cached_helper(path, stream, length, digest):
    # One volatile slot per node, even across upgrades. Only verified compressed
    # bytes enter the cache. Never execute from it or store the SSH job there.
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    directory = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        lock_cache(directory)
        slot = 'helper.gz'
        try:
            fd = os.open(slot, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            pass
        else:
            with os.fdopen(fd, 'rb') as f:
                info = os.fstat(fd)
                if not private_file(info):
                    raise ValueError('unsafe helper')
                if info.st_size == length:
                    data = f.read(length)
                    if len(data) == length and hashlib.sha256(data).hexdigest().encode() == digest:
                        fcntl.flock(directory, fcntl.LOCK_UN)
                        print('hit', flush=True)
                        return data
        fcntl.flock(directory, fcntl.LOCK_UN)
        print('send', flush=True)
        data = stream.read(length)
        if len(data) != length or hashlib.sha256(data).hexdigest().encode() != digest:
            raise ValueError('invalid helper')
        lock_cache(directory)
        try:
            info = os.stat(slot, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if not private_file(info):
                raise ValueError('unsafe helper')
        tmp = secrets.token_hex(16)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
            os.replace(tmp, slot, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(tmp, dir_fd=directory)
            except FileNotFoundError:
                pass
        return data
    finally:
        os.close(directory)


def cancelled():
    # No more input is expected after the job and optional helper.
    return bool(select.select([sys.stdin], [], [], 0)[0])


def main():
    global nonce, size, block
    signal.signal(signal.SIGHUP, stop)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(40)
    job = json.loads(sys.stdin.buffer.readline(65536))
    master, node = (ipaddress.ip_address(job[k]) for k in ('master', 'node'))
    if master.version != node.version:
        return 1
    peer, local = str(master), str(node)
    if node.version == 6:
        family, tool = socket.AF_INET6, 'ip6tables'
        # bind alone is insufficient on hosts with ip_nonlocal_bind enabled.
        links = json.loads(subprocess.check_output(['ip', '-j', '-6', 'addr', 'show', 'up'], timeout=3))
        if not any(ipaddress.ip_address(a['local']) == node and not a.get('tentative')
                   and not a.get('dadfailed') for link in links for a in link.get('addr_info', [])):
            print('unavailable', flush=True)
            return 1
    else:
        family, tool = socket.AF_INET, 'iptables'
        # The SSH peer sees the translated source behind IPv4 NAT. For IPv6
        # management neither SSH address describes the IPv4 data path.
        src, _, dst, _ = os.environ['SSH_CONNECTION'].split()
        if ipaddress.ip_address(src).version == 4:
            peer = str(ipaddress.IPv4Address(src))
    if not shutil.which(tool):
        return 78
    inbound, size, nonce = job['inbound'], job['size'], job['nonce']
    awg = inbound['protocol'] == 'awg'
    control = awg and size == 0
    if control:
        signal.alarm(18)
    udp = awg or inbound['protocol'] == 'hysteria'
    with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        try:
            s.bind((local, 0))
        except OSError as exc:
            if family != socket.AF_INET or exc.errno != errno.EADDRNOTAVAIL:
                raise
            # DNAT: the public IPv4 may not exist on the node itself.
            local = str(ipaddress.IPv4Address(dst))
            s.bind((local, 0))
        port = s.getsockname()[1]
    if port in (job['exclude'], job.get('ssh')) or port < 1024:
        print('unsafe', flush=True)
        return 1
    if awg:
        print(os.uname().machine, flush=True)
        length, digest = sys.stdin.buffer.readline(100).split()
        length = int(length)
        if not 0 < length <= 16 << 20:
            return 1
        if control:
            data = cached_helper('/run/xkit-awgprobe', sys.stdin.buffer, length, digest)
        else:
            data = sys.stdin.buffer.read(length)
            if len(data) != length or hashlib.sha256(data).hexdigest().encode() != digest:
                return 1
        config = dict(inbound, port=port, nonce=nonce, size=size)
        server = None
    else:
        block = os.urandom(65536)
        inbound.update(listen=local, port=port)
        server = HTTPServer(('127.0.0.1', 0), Payload)
        config = {'inbounds': [inbound], 'outbounds': [{'protocol': 'freedom', 'settings': {
            'redirect': '127.0.0.1:' + str(server.server_port),
            'finalRules': [{'action': 'allow', 'ip': ['127.0.0.1/32']}]}}]}
    # Only the selected path, for this protocol and port. Kernel expiry also covers SIGKILL.
    expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=20 if control else 45)
    args = ['-p', 'udp' if udp else 'tcp', '-s', peer, '-d', local, '--dport', str(port),
            '-m', 'time', '--datestop', expiry.strftime('%Y-%m-%dT%H:%M:%S'),
            '-m', 'comment', '--comment', 'xkit-check-' + secrets.token_hex(8), '-j', 'ACCEPT']
    os.nice(10)
    env = dict(os.environ, GOMEMLIMIT='48MiB', GOMAXPROCS='1')
    child = None
    rule_attempted = False
    try:
        if awg:
            # Only the signed panel supplies the helper. No credentials in the
            # executable or argv; remove the private staging directory at startup.
            with tempfile.TemporaryDirectory(dir='/var/tmp', prefix='xkit-check-') as tmp:
                path = os.path.join(tmp, 'awgprobe')
                with open(path, 'xb') as f:
                    f.write(gzip.decompress(data))
                os.chmod(path, 0o700)
                if cancelled():
                    return 1
                child = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, env=env, preexec_fn=child_guard)
        else:
            if cancelled():
                return 1
            child = subprocess.Popen(['/usr/local/bin/xray', 'run', '-config', 'stdin:'],
                                     stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, env=env, preexec_fn=child_guard)
        if server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        assert child.stdin is not None
        child.stdin.write(json.dumps(config).encode())
        child.stdin.close()
        if awg:
            if child.stdout is None or child.stdout.readline(32).strip() != b'ready':
                return 1
        else:
            time.sleep(0.35)
        if child.poll() is not None or cancelled():
            return 1
        # A timeout or signal can interrupt iptables after the kernel accepted it.
        rule_attempted = True
        rule(tool, '-I', args)
        print(port, flush=True)
        # EOF on the SSH channel ends the test even if the master crashed.
        select.select([sys.stdin], [], [], 15 if control else 34)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            with ExitStack() as cleanup:
                if server:
                    cleanup.callback(server.server_close)
                if child is not None:
                    cleanup.callback(child.wait, timeout=3)
                    child.kill()
        finally:
            if rule_attempted:
                rule(tool, '-D', args)
    return 0


parent = os.getpid()


def child_guard():
    if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(1)


if __name__ == '__main__':
    sys.exit(main())