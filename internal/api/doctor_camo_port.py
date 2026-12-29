"""One local UFW transaction. No CLI subprocess may re-enter ufw.lock."""
import copy
import fcntl
import gettext
import hashlib
import io
import ipaddress
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ufw import applications, util
from ufw.common import UFWRule
from ufw.frontend import UFWFrontend, parse_command

sys.argv[0] = '/usr/sbin/ufw'
gettext.install('ufw')
mode, target, saved_ssh, proposal, owner = sys.argv[1:]
port = int(target)
cover = 'XKIT:cover:'
legacy = r'XKIT:camo-hy2(?:-[A-Za-z0-9]{6}|:[0-9a-f]{24})'
versions = (False, True)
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


def guard():
    ssh = file(Path('/var/lib/xkit-panel/ssh_port')).decode().strip()
    require(1 <= int(ssh) <= 65535 and str(int(ssh)) == ssh and saved_ssh in ('', ssh)
            and 1024 <= port <= 65535 and port not in (int(ssh), 8080, 8081, 62789))
    # The caller validates the site. Reject other TCP services even during a reload.
    sockets = subprocess.check_output(['ss', '-Hlnpt', 'sport = :' + target], timeout=2, text=True)
    listeners = {}
    for row in sockets.splitlines():
        pid = int(Path('/run/nginx.pid').read_text())
        proc = Path(f'/proc/{pid}')
        require(pid > 1 and (proc / 'exe').samefile('/usr/sbin/nginx') and (proc / 'root').samefile('/'))
        addr = row.split()[3]
        require(f'("nginx",pid={pid},' in row and row.count('pid=') == row.count('("nginx",pid=')
                and addr.endswith(':' + target) and addr not in listeners)
        listeners[addr] = (pid, (proc / 'stat').read_text().split()[21])
    return ssh, listeners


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
    web = {}
    expected = []
    apps = {}
    for r in b.get_rules():
        if r.v6 != v6:
            continue
        require(r.action == 'allow' and r.direction == 'in' and not r.forward and not r.logtype
                and not r.interface_in and not r.interface_out and r.dst == any_ip
                and not r.sapp and r.sport == 'any' and r.protocol in ('tcp', 'udp', 'any'))
        # UFW's decoder silently truncates an odd trailing hex digit.
        require(util.hex_encode(r.get_comment()) == r.comment)
        if r.dapp:
            apps.setdefault((r.dapp, r.src, r.comment), []).append(
                r.dport if r.protocol == 'any' else r.dport + '/' + r.protocol)
        for span in r.dport.split(','):
            lo, _, hi = span.partition(':')
            require(1 <= int(lo) <= int(hi or lo) <= 65535)
            for p in (80, 443, port):
                if r.protocol != 'udp' and int(lo) <= p <= int(hi or lo):
                    require(r.src == any_ip and r.dport == str(p) and not r.dapp and p not in web)
                    web[p] = r
                    if p == port:
                        require('ssh' not in r.get_comment().lower() or re.fullmatch(legacy, r.get_comment()))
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
    require(80 in web and 443 in web)
    return web.get(port), expected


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


def snapshot(interrupted=None):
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
    require(saved == [rendered(b, v) for v in versions])
    families = [check_family(b, v) for v in versions]
    tables = [live(b, v) for v in versions]
    for v in versions:
        require(tables[v] == families[v][1] or (v, tables[v]) == interrupted)
    return b, [item[0] for item in families], defaults, saved, tables


def classify(b, pair):
    if pair == [None, None]:
        return 'missing', ''
    # Only the historical rule was dual stack. Do not expose a future IPv6
    # service when the requested site has a single IPv4 listener.
    if pair[0] and not pair[1]:
        marker = pair[0].get_comment()
        require(pair[0].protocol == 'tcp' and re.fullmatch(cover + '[0-9a-f]{32}', marker)
                and sum(r.get_comment() == marker for r in b.get_rules()) == 1)
        return 'owned', marker[len(cover):]
    require(all(pair))
    marker = pair[0].get_comment()
    require(marker == pair[1].get_comment() and pair[0].protocol == pair[1].protocol)
    if marker.startswith('XKIT:cover') or marker.startswith('XKIT:camo-hy2'):
        require(pair[0].protocol == 'tcp' and sum(r.get_comment() == marker for r in b.get_rules()) == 2)
        require(port == 8443 and re.fullmatch(legacy, marker))
        return 'legacy', marker
    return 'allowed', ''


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


def fix(b, pair, defaults, saved, active, identity):
    backup(defaults, saved)
    opening = mode == 'enable'
    expected, rules, positions = [], [], []
    if opening:
        marker = cover + owner
        rule = parse_command([sys.argv[0], 'allow', target + '/tcp', 'comment', marker]).data['rule']
    for v in versions:
        if v and (opening or pair[v] is None):
            expected.append(saved[v])
            continue
        candidate = copy.deepcopy(b)
        entries = candidate.rules6 if v else candidate.rules
        if opening:
            r = rule.dup_rule()
            r.set_v6(v)
            r.normalize()
            entries.append(r)
        else:
            r = pair[v].dup_rule()
            index, = [i for i, item in enumerate(entries) if UFWRule.match(item, r) == 0]
            entries.pop(index)
            r.remove = True
            positions.append(index)
        expected.append(rendered(candidate, v))
        rules.append(r)

    # A child which never reached a write cannot own an intervening change.
    reader, writer = os.pipe()

    def apply():
        previous = saved.copy()
        for r, after in zip(rules, expected):
            v = r.v6
            current, _, policy, actual, _ = snapshot()
            require(policy == defaults and actual == previous and guard() == identity
                    and file(users[v]) == saved[v])
            os.write(writer, bytes([v]))
            current.set_rule(r.dup_rule(), allow_reload=False)
            require(file(users[v]) == after)
            previous[v] = after
        current, result, policy, actual, _ = snapshot()
        require(actual == expected and defaults == policy and guard() == identity)
        require(classify(current, result) == (('owned', owner) if opening else ('missing', '')))

    def undo(v):
        # Never restore a whole backup over an intervening administrative edit.
        if file(users[v]) != expected[v]:
            return
        prefix = 'ufw6' if v else 'ufw'
        extra = f'-A {prefix}-user-input -p tcp -m tcp --dport {target} -j ACCEPT'
        r = rules[v].dup_rule()
        if opening:
            current = UFWFrontend(False).backend
            current.caps = b.caps
            entries = current.rules6 if v else current.rules
            require(current.is_enabled() and rendered(current, v) == expected[v]
                    and entries and UFWRule.match(entries[-1], r) == 0
                    and live(current, v, rollback=True) in (active[v], active[v] + [extra])
                    and file(users[v]) == expected[v])
            r.remove = True
            current.set_rule(r, allow_reload=False)
            return
        # set_rule persists first. An interrupted delete can leave the live
        # rule intact; never append it twice or reload unrelated ACLs.
        without = active[v].copy()
        index = without.index(extra)
        without.pop(index)
        current, _, policy, actual, tables = snapshot(interrupted=(v, active[v]))
        table = tables[v]
        require(policy == defaults and actual[v] == expected[v]
                and actual[not v] in (saved[not v], expected[not v])
                and table in (active[v], without) and guard() == identity)
        entries = current.rules6 if v else current.rules
        r.remove = False
        entries.insert(positions[v], r)
        require(rendered(current, v) == saved[v] and file(users[v]) == expected[v])
        current._write_rules(v)
        if table == without:
            require(file(users[v]) == saved[v] and live(current, v) == without and guard() == identity)
            tool = current.ip6tables if v else current.iptables
            subprocess.check_call([tool, '-I', prefix + '-user-input', str(index + 1),
                                   '-p', 'tcp', '--dport', target, '-j', 'ACCEPT'], timeout=2)

    def verify():
        _, _, policy, actual, tables = snapshot()
        require(actual == saved and defaults == policy and tables == active)

    if not cancelled and bounded(apply):
        return 'committed'
    os.close(writer)
    for v in reversed(os.read(reader, 2)):
        bounded(lambda: undo(bool(v)), rollback=True)
    return 'restored' if bounded(verify, rollback=True) else 'manual'


def main():
    try:
        b, pair, defaults, saved, active = snapshot()
    except StopIteration:
        return 'off'
    except Exception:
        return 'blocked'
    try:
        identity = guard()
        state, found = classify(b, pair)
        # The site may start after confirmation. Pin its sockets only during the write.
        key = digest(repr((target, saved_ssh, identity[0], defaults, saved, active)).encode())
        if mode == 'inspect':
            return f'{state} {key} {found}'.strip()
        require(key == proposal and not cancelled)
        if mode == 'enable':
            require(re.fullmatch('[0-9a-f]{32}', owner))
            if state == 'owned' and owner == found:
                return 'committed'
            require(state == 'missing' and not any(r.get_comment() == cover + owner for r in b.get_rules()))
        else:
            require(mode == 'disable' and state in ('owned', 'legacy') and owner == found)
    except Exception:
        return 'blocked'
    return fix(b, pair, defaults, saved, active, identity)


os.umask(0o077)
if mode != 'inspect':
    signal.signal(signal.SIGTERM, cancel)
    with open('/run/ufw.lock', 'a') as lock:
        fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(main())
else:
    try:
        lock = open('/run/ufw.lock', 'rb')
        fcntl.lockf(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except FileNotFoundError:
        pass
    print(main())
