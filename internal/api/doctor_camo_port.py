"""One local UFW transaction. No CLI subprocess may re-enter ufw.lock."""
import copy
import fcntl
import gettext
import hashlib
import http.client
import io
import ipaddress
import os
import re
import secrets
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

from ufw import applications, util
from ufw.common import UFWRule
from ufw.frontend import UFWFrontend, parse_command

sys.argv[0] = '/usr/sbin/ufw'
gettext.install('ufw')
domain, config_hash, ssh_port, proposal = sys.argv[1:]
root = Path('/etc/ufw')
users = [root / 'user.rules', root / 'user6.rules']
# UFW 0.36.2 / iptables -S, stock INPUT path excluding the variable user
# and logging rules. Unknown layouts need manual review, not a new allow.
stock = ['f3e66cdc29ead402fdd7640a56ab803d7317c26e019503009c6d4623e71af1e5',
         '584a7775b71a92f53f3e75a512ba613b28f4409a255817f9309bfb064fecd1e3']


def require(ok):
    if not ok:
        raise ValueError()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_uid
            and not st.st_mode & 0o022 and st.st_size < 4 << 20)
    return path.read_bytes()


def exclusive_vhost():
    # Reload affects the whole master. Accept only nginx.org's unmodified
    # package files and the installer vhost, not even unrelated pending sites.
    base = Path('/etc/nginx')
    for path in (base, base / 'conf.d'):
        st = path.lstat()
        require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022)
    files = subprocess.check_output(['dpkg-query', '-W', '-f=${Conffiles}', 'nginx'], timeout=2, text=True)
    entries = [line.split() for line in files.splitlines()]
    paths = [base / 'nginx.conf', base / 'mime.types']
    for path in sorted((base / 'conf.d').glob('*.conf')):
        if path.name != 'xkit-panel.conf':
            require(path.name == 'default.conf')
            paths.append(path)
    contents = {path: file(path) for path in paths}
    for path, data in contents.items():
        require([str(path), hashlib.md5(data, usedforsecurity=False).hexdigest()] in entries)
    panel = base / 'conf.d/xkit-panel.conf'
    contents[panel] = file(panel)
    require(digest(contents[panel]) == config_hash)
    # Match the entire nginx -T dump in package include order, not a few
    # directives. Never run -T during diagnosis or expose the dump in logs.
    dump = hashlib.sha256()
    for path, data in contents.items():
        dump.update(b'# configuration file ' + bytes(path) + b':\n' + data + b'\n')
    default = re.sub(rb'#[^\n]*', b'', contents.get(base / 'conf.d/default.conf', b''))
    dual = any(re.search(rb'\blisten\s+\[::\]:80\s*;', data) for data in (contents[panel], default))
    return dump.hexdigest(), contents[panel], dual


def workers(pid):
    children = Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
    require(children and all(Path(f'/proc/{child}/cmdline').read_bytes().rstrip(b'\0') ==
                             b'nginx: worker process' for child in children))
    return set(children)


def reload_site(owner):
    pid = owner['pid']
    with closing(os.fdopen(os.pidfd_open(pid), 'rb', buffering=0)) as master:
        test = subprocess.run(['/usr/sbin/nginx', '-T'], check=True, timeout=3, capture_output=True)
        require(digest(test.stdout) == owner['config'] and b'conflicting server name' not in test.stderr.lower())
        require(site() == owner and not cancelled)
        old = workers(pid)
        signal.pidfd_send_signal(master.fileno(), signal.SIGHUP)
        end = time.monotonic() + 5
        while any(Path(f'/proc/{child}').exists() for child in old):
            require(time.monotonic() < end)
            time.sleep(.05)
        new = workers(pid)
        require(new.isdisjoint(old) and site() == owner and workers(pid) == new)
        return new


def site():
    config, conf, dual = exclusive_vhost()
    pid = int(Path('/run/nginx.pid').read_text())
    proc = Path(f'/proc/{pid}')
    require(pid > 1 and (proc / 'exe').samefile('/usr/sbin/nginx') and (proc / 'root').samefile('/'))
    require(re.fullmatch(rb'nginx: master process (?:/usr/sbin/)?nginx(?: -c /etc/nginx/nginx\.conf)?',
                         (proc / 'cmdline').read_bytes().rstrip(b'\0')))
    start = (proc / 'stat').read_text().split()[21]
    rows = subprocess.check_output(['ss', '-Hlnptu'], timeout=2, text=True).splitlines()
    expected = {'0.0.0.0:80', '127.0.0.1:8081', '0.0.0.0:8443'}
    if dual:
        expected.add('[::]:80')
    master = f'("nginx",pid={pid},'
    for row in rows:
        proto, _, _, _, addr = row.split()[:5]
        ours = master in row
        if proto == 'tcp' and addr.endswith(':8443'):
            require(ours and addr == '0.0.0.0:8443')
        if ours:
            require(proto == 'tcp' and addr in expected)
            expected.remove(addr)
    require(not expected and master not in subprocess.check_output(['ss', '-Hlxnp'], timeout=2, text=True))
    folder = '/var/www/camo-custom' if b'root /var/www/camo-custom;' in conf else '/var/www/camo'
    index = Path(folder, 'index.html')
    st = index.lstat()
    require(stat.S_ISREG(st.st_mode) and 0 < st.st_size < 64 << 20)
    body = index.read_bytes()
    cert, = re.findall(rb'    ssl_certificate (\S+);', conf)
    cert = cert.decode()
    leaf = ssl.PEM_cert_to_DER_cert(Path(cert).read_text().split('-----END CERTIFICATE-----', 1)[0]
                                   + '-----END CERTIFICATE-----')
    if cert == '/etc/xkit-panel/tls/fullchain.pem':
        ipaddress.ip_address(domain)
        ctx = ssl.create_default_context(cafile=cert)
        ctx.check_hostname = False  # IP installation: exact leaf, no SAN
    else:
        ctx = ssl.create_default_context()
    # nginx can select a different server on the explicit 127.0.0.1 bind.
    for addr in ('127.0.0.1', '127.0.0.2'):
        with closing(http.client.HTTPConnection(addr, 8443, timeout=2)) as conn:
            conn.connect()
            conn.sock = ctx.wrap_socket(conn.sock, server_hostname=domain)
            require(conn.sock.getpeercert(binary_form=True) == leaf)
            conn.request('GET', '/', headers={'Host': domain})
            resp = conn.getresponse()
            require(resp.status == 200 and resp.read(len(body) + 1) == body)
    return dict(domain=domain, config=config, ssh=ssh_port, pid=pid, start=start, leaf=digest(leaf), body=digest(body))


def live(b, v6, rollback=False):
    tool, prefix = (b.ip6tables, 'ufw6') if v6 else (b.iptables, 'ufw')
    lines = subprocess.check_output([tool, '-S'], timeout=2, text=True).splitlines()
    user = [line for line in lines if line.startswith(f'-A {prefix}-user-input ')]
    if rollback:
        return user
    for line in lines:
        if line.startswith(f'-A {prefix}-after-logging-input '):
            require(' -j LOG ' in line)
    path = ''.join(line + '\n' for line in lines if re.match(
        r'^-A (INPUT |ufw6?-(before-input|before-logging-input|not-local|after-input|reject-input|track-input|skip-to-policy-input) )', line))
    require('-P INPUT DROP' in lines and '-P OUTPUT ACCEPT' in lines
            and '-P FORWARD DROP' in lines and digest(path.encode()) == stock[v6])
    return user


def check_family(b, v6):
    prefix, any_ip = ('ufw6', '::/0') if v6 else ('ufw', '0.0.0.0/0')
    web = set()
    expected = []
    apps = {}
    for r in b.get_rules():
        if r.v6 != v6:
            continue
        require(r.action == 'allow' and r.direction == 'in' and not r.forward and not r.logtype
                and not r.interface_in and not r.interface_out and r.dst == any_ip
                and not r.sapp and r.sport == 'any' and r.protocol in ('tcp', 'udp', 'any'))
        if r.dapp:
            apps.setdefault((r.dapp, r.src, r.comment), []).append(
                r.dport if r.protocol == 'any' else r.dport + '/' + r.protocol)
        for span in r.dport.split(','):
            lo, _, hi = span.partition(':')
            require(1 <= int(lo) <= int(hi or lo) <= 65535)
            for port in (80, 443, 8443):
                if r.protocol != 'udp' and int(lo) <= port <= int(hi or lo):
                    require(r.src == any_ip and r.dport == str(port) and not r.dapp and port not in web)
                    web.add(port)
        source = '' if r.src == any_ip else f' -s {ipaddress.ip_network(r.src)}'
        for proto in ('tcp', 'udp') if r.protocol == 'any' else (r.protocol,):
            match = 'multiport --dports' if r.multi else proto + ' --dport'
            line = f'-A {prefix}-user-input{source} -p {proto} -m {match} {r.dport}'
            if r.dapp:
                name = r.dapp.replace(' ', '%20')
                line += f' -m comment --comment "\\\'dapp_{name}\\\'"'
            expected.append(line + ' -j ACCEPT')
    for (name, _, _), groups in apps.items():
        require(groups == applications.get_ports(b.profiles[name]))
    require({80, 443} <= web and live(b, v6) == expected)
    return 8443 in web, expected


def rendered(b, v6):
    # Compare even the unparsed parts of user.rules with UFW's own dry run.
    dry = copy.copy(b)
    dry.dryrun = True
    util.msg_output = io.StringIO()
    try:
        dry._write_rules(v6)
        return util.msg_output.getvalue().encode()
    finally:
        util.msg_output = None


def snapshot():
    b = UFWFrontend(False).backend
    status = b.get_status(verbose=True)
    if not b.is_enabled() and status.strip() == 'Status: inactive':
        raise StopIteration()
    require(status.startswith('Status: active\n') and b.is_enabled() and b.use_ipv6())
    for key, value in [('default_input_policy', 'drop'), ('default_output_policy', 'accept'),
                       ('default_forward_policy', 'drop'), ('default_application_policy', 'skip'),
                       ('manage_builtins', 'no')]:
        require(b.defaults[key] == value)
    for base in ('before', 'after'):
        for suffix in ('.init', '.rules', '6.rules'):
            name = base + suffix
            package = Path('/usr/share/ufw', '' if suffix == '.init' else 'iptables', name)
            require(file(root / name) == package.read_bytes())
    defaults = [file(Path('/etc/default/ufw')), file(root / 'ufw.conf')]
    saved = [file(path) for path in users]
    # initcaps probes with temporary firewall rules. Derive only the footer
    # format from the saved files; this action never requests rate limiting.
    b.caps = {'limit': {str(i): b'-user-limit-accept ' in saved[v] for v, i in enumerate((4, 6))}}
    require(saved == [rendered(b, v) for v in (False, True)])
    families = [check_family(b, v) for v in (False, True)]
    require(families[0][0] == families[1][0])
    return b, families[0][0], defaults, saved, [item[1] for item in families]


def backup(defaults, saved):
    base = Path('/var/lib/xkit-panel')
    st = base.lstat()
    require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022)
    folder = Path(tempfile.mkdtemp(prefix='camo-ufw-', dir=base))
    for name, data in zip(('ufw', 'ufw.conf', 'user.rules', 'user6.rules'), defaults + saved):
        path = folder / name
        with path.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        require(file(path) == data and path.stat().st_mode & 0o777 == 0o600)


cancelled = False


def cancel(signum, frame):
    global cancelled
    cancelled = True


def bounded(action, rollback=False):
    # UFW's own helpers have unbounded waits. The parent keeps the POSIX
    # lock and the exact plan even if a writer or its subprocess hangs.
    end = time.monotonic() + (4 if rollback else 25)
    try:
        pid = os.fork()
    except OSError:
        return False
    if not pid:
        try:
            os.setpgid(0, 0)
            action()
        except BaseException:
            os._exit(1)
        os._exit(0)
    while (rollback or not cancelled) and time.monotonic() < end:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return status == 0 and (rollback or not cancelled)
        time.sleep(.025)
    # Do not let a late iptables append race compensation.
    os.kill(pid, signal.SIGKILL)
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # child had not yet created its group
    os.waitpid(pid, 0)
    return False


def fix(b, defaults, saved, active, owner, generation):
    backup(defaults, saved)
    marker = 'XKIT:camo-hy2:' + secrets.token_hex(12)
    rule = parse_command([sys.argv[0], 'allow', '8443/tcp', 'comment', marker]).data['rule']
    expected, rules = [], []
    for v in (False, True):
        r = rule.dup_rule()
        r.set_v6(v)
        r.normalize()
        candidate = copy.deepcopy(b)
        (candidate.rules6 if v else candidate.rules).append(r)
        expected.append(rendered(candidate, v))
        rules.append(r)

    def apply():
        previous = saved.copy()
        for r, after in zip(rules, expected):
            v = r.v6
            require(site() == owner and workers(owner['pid']) == generation
                    and defaults == [file(Path('/etc/default/ufw')), file(root / 'ufw.conf')]
                    and [file(path) for path in users] == previous and live(b, v) == active[v])
            b.set_rule(r.dup_rule(), allow_reload=False)
            require(file(users[v]) == after)
            previous[v] = after
        _, opened, policy, actual, _ = snapshot()
        require(opened and actual == expected and defaults == policy and site() == owner
                and workers(owner['pid']) == generation)

    def undo(r):
        # Never restore a whole backup over an intervening administrative edit.
        v = r.v6
        if file(users[v]) != expected[v]:
            return
        current = UFWFrontend(False).backend
        current.caps = b.caps
        actual = current.rules6 if v else current.rules
        prefix = 'ufw6' if v else 'ufw'
        extra = f'-A {prefix}-user-input -p tcp -m tcp --dport 8443 -j ACCEPT'
        if (current.is_enabled() and actual and UFWRule.match(actual[-1], r) == 0
                and live(current, v, rollback=True) in (active[v], active[v] + [extra])
                and file(users[v]) == expected[v]):
            r.remove = True
            current.set_rule(r, allow_reload=False)

    def verify():
        _, opened, policy, actual, tables = snapshot()
        require(not opened and actual == saved and defaults == policy and tables == active)

    if not cancelled and bounded(apply):
        return 'committed'
    for r in reversed(rules):
        bounded(lambda: undo(r), rollback=True)
    return 'restored' if bounded(verify, rollback=True) else 'manual'


def main():
    try:
        b, opened, defaults, saved, active = snapshot()
    except StopIteration:
        return 'off'
    except (ValueError, KeyError):
        return 'policy'
    try:
        owner = site()
    except Exception:
        return 'site'
    if opened:
        return 'ok'
    key = digest(repr((owner, defaults, saved, active)).encode())
    if not proposal:
        return 'missing ' + key
    if key != proposal or cancelled:
        return 'stale'
    try:
        generation = reload_site(owner)
    except Exception:
        return 'site'
    return fix(b, defaults, saved, active, owner, generation)


os.umask(0o077)
if proposal:
    signal.signal(signal.SIGTERM, cancel)
    lock = util.create_lock('/run/ufw.lock')
    require(lock is not None)
    try:
        print(main())
    finally:
        util.release_lock(lock)
else:
    try:
        lock = open('/run/ufw.lock', 'rb')
        fcntl.lockf(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except FileNotFoundError:
        pass
    print(main())