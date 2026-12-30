#!/usr/bin/env bash
# Real filter, synthetic listeners: never use the host network, UFW files or SSH.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
host_net=$(readlink /proc/self/ns/net)
if (( !$# )); then
  set -- public public6 legacy legacy6 inactive inactive6 custom inactive-custom drift \
    partial legacy-partial6 inactive-partial6 minimal old-ready inactive-preflight rollback-busy rollback-release read-errors
fi
for scenario; do
unshare -Urmpnf --mount-proc --propagation private env -i PATH="$PATH" LC_ALL=C GOMAXPROCS=1 \
  scenario="$scenario" HOST_NET="$host_net" SRC="$PWD" TMPDIR=/tmp bash -esuo pipefail <<'LAB'
[[ $$ == 1 && $EUID == 0 && -n $HOST_NET && $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(ip -o link | cut -d: -f2 | xargs) == lo ]]
for dir in /run /var /tmp /etc/default /etc/ufw /etc/ssh; do mount -t tmpfs -o mode=755 tmpfs "$dir"; done
cd /tmp
umask 022
# Match the isolated preflight without reading the host's configuration.
printf '%s\n' IPV6=yes DEFAULT_INPUT_POLICY=DROP DEFAULT_OUTPUT_POLICY=ACCEPT \
  DEFAULT_FORWARD_POLICY=DROP DEFAULT_APPLICATION_POLICY=SKIP MANAGE_BUILTINS=no \
  IPT_SYSCTL=/etc/ufw/sysctl.conf IPT_MODULES= > /etc/default/ufw
cp /usr/share/ufw/iptables/*.rules /etc/ufw/
cp /usr/share/ufw/{ufw.conf,after.init,before.init} /etc/ufw/
mkdir /etc/ufw/applications.d /var/log
: > /etc/ufw/sysctl.conf
ip link set lo up
printf '[OpenSSH]\ntitle=Lab\ndescription=SSH\nports=22/tcp\n[ispmanager]\ntitle=Lab\ndescription=Lab profile\nports=1500,1501/tcp|5353/udp|5500:5510/tcp\n' > /etc/ufw/applications.d/lab
ip netns add peer
ip link add local0 type veth peer name peer0 netns peer
ip link set local0 up
ip addr add 192.0.2.10/24 dev local0
ip -6 addr add 2001:db8::10/64 dev local0 nodad
ip -n peer link set peer0 up
for i in 1 2; do
  ip -n peer addr add 192.0.2.$i/24 dev peer0
  ip -n peer -6 addr add 2001:db8::$i/64 dev peer0 nodad
done
/usr/bin/python3 -IB - <<'PY'
import fcntl
import json
import os
import socket
import subprocess as sp
import threading
import time
from pathlib import Path

src = Path(os.environ['SRC'], 'internal/masterssh/ufw.py')
scenario = os.environ['scenario']
peer = '192.0.2.1'
port = 24123
owner = '0123456789abcdef01234567'
mode = 'fresh'


def ufw(*args):
    p = sp.run(['ufw', *args], text=True, capture_output=True, timeout=15)
    assert p.returncode == 0, (args, p.stderr)
    return p.stdout


def state():
    return [(path.read_bytes(), path.stat().st_mtime_ns) for path in
            sorted(Path('/etc/ufw').rglob('*')) if path.is_file()] + [
        sp.check_output([tool, '-S']) for tool in ('iptables', 'ip6tables')]


def call(op, expected, snapshot=None, *, interrupt=0, failure=None, **extra):
    args = dict(op=op, owner=owner, port=port, peer=peer, mode=mode, snapshot=snapshot or {})
    args.update(extra)
    before = state()
    assert src.exists(), 'master SSH UFW engine missing'
    source = src.read_text()
    if failure:
        tool, fault = failure
        Path('injected').unlink(missing_ok=True)
        source = f"""
import subprocess
real_output = subprocess.check_output
def failed_read(cmd, **kwargs):
    if Path(cmd[0]).name == {tool!r}:
        Path('injected').touch()
        {fault}
    return real_output(cmd, **kwargs)
subprocess.check_output = failed_read
""" + source
    if scenario == 'inactive-preflight':
        # Simulate a host whose enabled filter cannot be verified by this build.
        source = source.replace('def require(ok):',
                              'active = ("unknown", "unknown")\ndef require(ok):')
    if interrupt:
        # Kill the actual worker after a specified edge. A lock contender must
        # lose even when the interrupted action was enable, not just file I/O.
        guard = """import fcntl
with open('/run/ufw.lock','a') as f:
    try: fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError: pass
    else: raise SystemExit(1)"""
        needle = '        pos = nxt'
        assert source.count(needle) == 1
        source = source.replace(needle, needle + f"""
        subprocess.run([sys.executable, '-IB', '-c', {guard!r}], check=True)
        if pos == {interrupt}:
            os._exit(73)""")
    result = sp.run(['/usr/bin/python3', '-I', '-B', '-c', source], input=json.dumps(args),
                    capture_output=True, text=True, timeout=20)
    assert not result.stderr, result.stderr
    if interrupt:
        assert result.returncode == 73 and not result.stdout, (op, interrupt, result.returncode)
        return
    if op == 'inspect' or expected in ('refused', 'busy'):
        assert state() == before, 'unexpected write'
    if failure:
        assert Path('injected').exists(), failure
    if expected in ('refused', 'busy'):
        code = 75 if expected == 'busy' else 1
        assert result.returncode == code and not result.stdout, (scenario, op, failure, result.returncode)
        return
    assert result.returncode == 0, (scenario, op, expected, result.returncode)
    reply = json.loads(result.stdout)
    assert reply['kind'] == expected, (scenario, op, expected, reply['kind'])
    extracted = peer if not args['peer'] and expected in ('legacy', 'ready') else ''
    assert reply['peer'] == extracted
    return reply['snapshot']


def network(stage):
    # Non-loopback TCP from two distinct addresses of each family. UFW accepts lo unconditionally.
    client = """
import socket, sys
for prefix in ('192.0.2.', '2001:db8::'):
    for suffix in ('1', '2'):
        src = prefix + suffix
        for port in (22, 24123, 80, 443):
            good = True
            try:
                socket.create_connection((prefix + '10', port), 0.35, (src, 0)).close()
            except TimeoutError:
                good = False
            expected = True
            if port == 22 and sys.argv[1] == 'ready':
                expected = src == sys.argv[2]
            if port == 24123 and sys.argv[1] in ('public', 'legacy'):
                expected = sys.argv[1] == 'legacy' and src == sys.argv[2]
            assert good == expected, (sys.argv[1], src, port, good, expected)
"""
    sp.run(['nsenter', '--net=/run/netns/peer', '/usr/bin/python3', '-IB', '-c', client,
            stage, peer], check=True, timeout=12)


listeners = [socket.create_server(('::', n), family=socket.AF_INET6, dualstack_ipv6=True,
                                  backlog=128) for n in (22, port, 80, 443)]
if scenario.endswith('6'):
    peer = '2001:db8::1'
if scenario.startswith('legacy'):
    mode = 'legacy'
initial = 'inactive' if scenario.startswith('inactive') else ('legacy' if mode == 'legacy' else 'public')
if scenario in ('minimal', 'old-ready'):
    if scenario == 'old-ready':
        ufw('allow', 'from', peer, 'to', 'any', 'port', '22', 'proto', 'tcp',
            'comment', 'XKIT:ssh-fallback-a1B2c3')
        ufw('allow', '24123/tcp', 'comment', 'XKIT:ssh-a1B2c3')
        ufw('--force', 'enable')
        call('inspect', 'ready', mode='audit', owner='', peer='')
        call('inspect', 'custom', peer='192.0.2.2')
    else:
        ufw('allow', 'OpenSSH')
        ufw('--force', 'enable')
        # Comments in an existing active filter are not permission to change it.
        with open('/etc/ufw/before.rules', 'a') as f:
            f.write('\n# admin documentation\n')
        snap = call('inspect', 'public')
        call('prepare', 'staged', snap)
        call('commit', 'ready', snap)
        assert len(ufw('show', 'added').splitlines()) == 3
        assert all(b'--dport 443 ' not in item and b'--dport 80 ' not in item for item in state()[-2:])
        call('rollback', 'public', snap)
        assert 'ufw allow OpenSSH' in ufw('show', 'added')
        duplicate = Path('/etc/ufw/applications.d/aaa')
        duplicate.write_text('[OpenSSH]\ntitle=Changed\ndescription=Changed\nports=22/tcp|24123/tcp\n')
        call('inspect', 'custom')
        duplicate.unlink()
        changed_profile = Path('/etc/ufw/applications.d/lab')
        changed_profile.write_text(changed_profile.read_text().replace('22/tcp', '22/tcp|24123/tcp'))
        call('inspect', 'custom')
    print('PASS:', scenario)
    raise SystemExit
if initial != 'inactive':
    ufw('allow', '80/tcp')
    ufw('allow', '443')
    ufw('allow', 'OpenSSH' if scenario.endswith('6') else '22/tcp')
    if mode == 'legacy':
        ufw('allow', 'from', peer, 'to', 'any', 'port', str(port), 'proto', 'tcp',
            'comment', 'XKIT:ssh-a1B2c3')
    ufw('allow', 'ispmanager', 'comment', 'admin  profile')
    ufw('--force', 'enable')
original = ufw('status', 'verbose'), ufw('show', 'added'), state()[-2:]
snap = call('inspect', initial)
audit = call('inspect', initial, mode='audit', owner='', peer='')
assert snap['source'] and snap['source'] == audit['source']
if mode == 'legacy':
    call('inspect', 'custom', peer='192.0.2.2')
call('commit', 'refused', snap)


def deny_edits(snap):
    for op in ('prepare', 'commit', 'rollback'):
        call(op, 'refused', snap)


def changed(path, old, new):
    data = path.read_bytes()
    assert old in data
    path.write_bytes(data.replace(old, new, 1))
    call('inspect', 'custom')
    deny_edits(snap)
    path.write_bytes(data)


ufwdir = Path('/etc/ufw')
app = ufwdir / 'applications.d/lab'
if scenario == 'read-errors':
    malformed = json.dumps({'nftables': [{'metainfo': {'json_schema_version': 1}}, {'chain': {}}]}).encode()
    for failure in [('nft', 'raise OSError(5, "I/O error")'),
                    ('nft', 'raise subprocess.CalledProcessError(1, cmd)'),
                    ('nft', 'raise subprocess.TimeoutExpired(cmd, 3)'),
                    ('nft', 'return b"{"'),
                    ('nft', f'return {malformed!r}'),
                    ('iptables', 'return "truncated"'),
                    ('ip6tables', 'raise subprocess.TimeoutExpired(cmd, 3)')]:
        call('inspect', 'refused', mode='audit', owner='', peer='', failure=failure)
    (ufwdir / 'before.rules').unlink()
    call('inspect', 'refused')
    print('PASS:', scenario)
    raise SystemExit
if scenario in ('rollback-busy', 'rollback-release'):
    call('prepare', 'staged', snap)
    call('commit', 'ready', snap)
    with open('/run/ufw.lock', 'a') as lock:
        fcntl.lockf(lock, fcntl.LOCK_EX)
        if scenario == 'rollback-busy':
            start = time.monotonic()
            call('rollback', 'busy', snap)
            assert 4.9 <= time.monotonic() - start < 10
        else:
            release = threading.Timer(0.5, fcntl.lockf, (lock, fcntl.LOCK_UN))
            release.start()
            try:
                call('rollback', initial, snap)
            finally:
                release.join()
    if scenario == 'rollback-busy':
        call('rollback', initial, snap)
    assert original == (ufw('status', 'verbose'), ufw('show', 'added'), state()[-2:])
    print('PASS:', scenario)
    raise SystemExit
if 'partial' in scenario:
    baseline = [entry[0] for entry in state()[:-2]]
    stage = 3 if initial == 'inactive' else 4
    end = stage + (8 if mode == 'legacy' else 6)
    for edge in (1, 2, stage, stage + 1, end - 3, end - 2, end - 1):
        snap = call('inspect', initial)
        if edge <= stage:
            call('prepare', 'killed', snap, interrupt=edge)
        else:
            call('prepare', 'staged', snap)
            call('commit', 'killed', snap, interrupt=edge)
        if edge == end - 2:
            # Resume the half-commit and interrupt its compensation as well.
            call('commit', 'ready', snap)
            call('rollback', 'killed', snap, interrupt=end - 4)
            network('staged')  # old access restored before either new allow disappears
        call('rollback', initial, snap)
        assert baseline == [entry[0] for entry in state()[:-2]]
        if initial != 'inactive':
            assert state()[-2:] == original[-1]
        call('inspect', initial)
    print('PASS:', scenario)
    raise SystemExit
if scenario == 'inactive-preflight':
    call('prepare', 'refused', snap)
    print('PASS:', scenario)
    raise SystemExit
if scenario == 'inactive-custom':
    assert not (ufwdir / 'user.rules').is_symlink()
    for name in ('before.init', 'after.rules', 'before6.rules'):
        changed(ufwdir / name, b'\n', b'\n# custom\n')
    changed(Path('/etc/default/ufw'), b'IPV6=yes', b'IPV6=yes\nIPV6=yes')
    changed(Path('/etc/default/ufw'), b'IPV6=yes', b'IPV6=yes\n IPV6=no')
    changed(ufwdir / 'ufw.conf', b'ENABLED=no', b'ENABLED=yes\nENABLED=no')
    ufw('allow', '80/tcp')
    call('inspect', 'custom')
    deny_edits(snap)
    print('PASS:', scenario)
    raise SystemExit
if scenario == 'custom':
    for spec in (('allow', 'from', peer, 'to', 'any', 'port', '22', 'proto', 'tcp'),
                 ('allow', 'from', '192.0.2.0/24', 'to', 'any', 'port', '22', 'proto', 'tcp'),
                 ('allow', 'from', '192.0.2.2'),
                 ('allow', 'from', peer, 'to', 'any', 'port', str(port), 'proto', 'tcp'),
                 ('allow', '24122:24124/tcp'), ('deny', '24123/tcp'), ('allow', '24123/tcp'),
                 ('allow', 'OpenSSH')):
        ufw(*spec)
        call('inspect', 'custom')
        deny_edits(snap)
        ufw('delete', *spec)
        call('inspect', 'public')
    changed(app, b'1500,1501', b'1500,24123')
    changed(ufwdir / 'user6.rules', b'### END RULES', b'-A ufw6-user-input -j ACCEPT\n### END RULES')
    sp.check_call('ip6tables -I ufw6-before-input -p tcp --dport 22 -j ACCEPT'.split())
    call('inspect', 'custom')
    deny_edits(snap)
    ufw('reload')
    sp.check_call('nft add table inet admin'.split())
    sp.check_call(['nft', 'add', 'chain', 'inet', 'admin', 'pre', '{ type filter hook input priority -1; policy drop; }'])
    call('inspect', 'custom')
    deny_edits(snap)
    print('PASS:', scenario)
    raise SystemExit
if scenario == 'drift':
    call('prepare', 'refused', dict(snap, source='0'*64))
    for wrong in (dict(owner='a'*24), dict(port=24124), dict(mode='audit'), dict(mode='legacy'),
                  dict(peer='192.0.2.2'), dict(peer='192.0.2.0/24')):
        call('prepare', 'refused', snap, **wrong)
    with open('/run/ufw.lock', 'a') as lock:
        fcntl.lockf(lock, fcntl.LOCK_EX)
        call('inspect', 'refused')
        call('prepare', 'refused', snap)
        call('commit', 'refused', snap)
        call('rollback', 'busy', snap)
    app.write_bytes(app.read_bytes().replace(b'Lab profile', b'Renamed'))
    deny_edits(snap)
    snap = call('inspect', 'public')
    rules = ufwdir / 'user.rules'
    clone = ufwdir / 'replacement'
    clone.write_bytes(rules.read_bytes())
    os.replace(clone, rules)
    call('prepare', 'refused', snap)
    snap = call('inspect', 'public')
    call('prepare', 'staged', snap)
    call('commit', 'refused', snap, owner='f'*24)
    call('rollback', 'refused', snap, peer='192.0.2.2')
    changed(ufwdir / 'user6.rules', ('XKIT:ssh-' + owner).encode().hex().encode(), b'61646d696e')
    changed(ufwdir / 'user6.rules', ('XKIT:ssh-' + owner).encode().hex().encode(),
            ('XKIT:ssh-' + owner).encode().hex().encode() + b'0')
    sp.check_call('ip6tables -I ufw6-user-input -p tcp --dport 24123 -j DROP'.split())
    deny_edits(snap)
    ufw('reload')
    ufw('allow', '5000/tcp', 'comment', 'admin')
    deny_edits(snap)
    print('PASS:', scenario)
    raise SystemExit
network(initial)
sp.check_call('nft add table inet f2b-table'.split())
sp.check_call(['nft', 'add', 'chain', 'inet', 'f2b-table', 'f2b-chain',
               '{ type filter hook input priority -1; policy accept; }'])
sp.check_call('nft add rule inet f2b-table f2b-chain ip saddr 192.0.2.99 tcp dport 22 drop'.split())
bans = sp.check_output('nft list table inet f2b-table'.split())
call('prepare', 'staged', snap)
call('inspect', 'staged')
network('staged')
assert ('XKIT:ssh-a1B2c3' in ufw('show', 'added')) == (mode == 'legacy')
call('commit', 'ready', snap)
call('inspect', 'ready', mode='audit', owner='', peer='')
added = ufw('show', 'added')
assert 'XKIT:ssh-a1B2c3' not in added
assert f"ufw allow {port}/tcp comment 'XKIT:ssh-{owner}'" in added
assert f"ufw allow from {peer} to any port 22 proto tcp comment 'XKIT:ssh-fallback-{owner}'" in added
if initial == 'inactive':
    assert len(added.splitlines()) == 5
    assert 'ufw allow 80/tcp ' in added and 'ufw allow 443/tcp ' in added
else:
    for row in original[1].splitlines():
        if '22/tcp' not in row and 'OpenSSH' not in row and 'XKIT:ssh-' not in row:
            assert row in added.splitlines(), row
network('ready')
ufw('reload')
call('inspect', 'ready')
network('ready')
call('rollback', initial, snap)
if initial == 'inactive':
    assert ufw('status').strip() == 'Status: inactive' and '(None)' in ufw('show', 'added')
    call('inspect', 'inactive')
else:
    assert original == (ufw('status', 'verbose'), ufw('show', 'added'), state()[-2:])
network(initial)
assert bans == sp.check_output('nft list table inet f2b-table'.split())
print('PASS:', scenario)
PY
LAB
done
