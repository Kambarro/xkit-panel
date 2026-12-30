"""Locked UFW transition for master SSH. No UFW CLI or reload under ufw.lock."""
import configparser
import copy
import errno
import fcntl
import gettext
import hashlib
import io
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

from ufw import applications, util
from ufw.common import UFWRule
from ufw.frontend import UFWFrontend

sys.argv[0] = '/usr/sbin/ufw'
os.environ.update(LC_ALL='C', PATH='/usr/sbin:/usr/bin:/sbin:/bin')
gettext.install('ufw')
root = Path('/etc/ufw')
package = Path('/usr/share/ufw')
users = (root / 'user.rules', root / 'user6.rules')
versions = (0, 1)
anywhere = ('0.0.0.0/0', '::/0')
prefix = ('ufw', 'ufw6')
# iptables -S (UFW 0.36.2 / low), excluding ONLY the ordered user-input ACL.
# Like doctor_camo_port.py, refuse unknown filter layouts, including shadow rules.
active = ('352395ee7422eb197e9c4f061905b5b85e9f14ea82eb773c3c1b3a6bbb01ae4c',
          '222d3a9417a70400d25e060a984a1b8a07b6a20f2177d772d9c52d59d3df5040')
stopped = ('21af2367a0f17c9b283a19c7570bfdc72dcce5b497a043543e44ae98fcdb87c7',
           'e61986a928e3eeb1577016dad187aa39a64c2ca8254adc151016f7bca8f695ba')
empty = tuple((package / 'iptables' / path.name).read_bytes() for path in users)
off = (None, None)


class CustomPolicy(Exception):
    pass


def require(ok):
    if not ok:
        raise CustomPolicy


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file(path):
    st = path.lstat()
    if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_uid
            and not st.st_mode & 0o022 and st.st_size < 4 << 20):
        raise ValueError
    return path.read_bytes()


def address(text):
    ip = ipaddress.ip_address(text)
    require(isinstance(text, str) and '%' not in text and not ip.is_unspecified
            and not ip.is_multicast and not ip.is_loopback and not getattr(ip, 'ipv4_mapped', None))
    return str(ip)


class Rule(NamedTuple):
    port: str
    proto: str = 'tcp'
    src: str = ''
    app: str = ''
    tag: str = ''

    def native(self, v):
        r = UFWRule('allow', self.proto, self.port, src=self.src or anywhere[v],
                    comment=util.hex_encode(self.tag))
        r.set_v6(bool(v))
        r.dapp = self.app
        return r

    def lines(self, v):
        source = f' -s {ipaddress.ip_network(self.src)}' if self.src else ''
        for proto in ('tcp', 'udp') if self.proto == 'any' else (self.proto,):
            match = 'multiport --dports' if ':' in self.port or ',' in self.port else proto + ' --dport'
            line = f'-A {prefix[v]}-user-input{source} -p {proto} -m {match} {self.port}'
            if self.app:
                name = self.app.replace(' ', '%20')
                line += f' -m comment --comment "\\\'dapp_{name}\\\'"'
            yield line + ' -j ACCEPT'


def rules(b, v, target):
    apps, result = {}, []
    for r in b.rules6 if v else b.rules:
        require(r.action == 'allow' and r.direction == 'in' and not r.forward and not r.logtype
                and not r.interface_in and not r.interface_out and r.dst == anywhere[v]
                and not r.sapp and r.sport == 'any' and r.protocol in ('tcp', 'udp', 'any'))
        require(util.hex_encode(r.get_comment()) == r.comment)
        net = ipaddress.ip_network(r.src)
        require(net.version == 4 + 2*v)
        if r.dapp:
            require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._+ -]{0,63}', r.dapp))
            apps.setdefault((r.dapp, r.src, r.comment), []).append(
                r.dport if r.protocol == 'any' else r.dport + '/' + r.protocol)
        require(r.dport != 'any')
        for span in r.dport.split(','):
            lo, _, hi = span.partition(':')
            require(1 <= int(lo) <= int(hi or lo) <= 65535)
            for port in ('22', target):
                if r.protocol != 'udp' and int(lo) <= int(port) <= int(hi or lo):
                    require(r.protocol == 'tcp' and r.dport == port and
                            (not r.dapp or (port == '22' and r.dapp == 'OpenSSH')))
        result.append(Rule(r.dport, r.protocol, '' if r.src == anywhere[v] else r.src,
                           r.dapp, r.get_comment()))
    for (name, _, _), groups in apps.items():
        require(groups == applications.get_ports(b.profiles[name]))
        if name == 'OpenSSH':
            require(groups == ['22/tcp'])
    return tuple(result)


def render(b, v, rows):
    # Even dry-run normally creates a temporary file. Capture only the native
    # serializer's stdout, without touching disk or probing live rate limits.
    dry = copy.copy(b)
    dry.dryrun = True
    setattr(dry, 'rules6' if v else 'rules', [r.native(v) for r in rows])
    previous = util.open_files, util.close_files, util.msg_output
    try:
        util.open_files = lambda path: None
        util.close_files = lambda files, update: require(not update)
        util.msg_output = io.StringIO()
        dry._write_rules(bool(v))
        return util.msg_output.getvalue().encode()
    finally:
        util.open_files, util.close_files, util.msg_output = previous


def live(b, v):
    tool = b.ip6tables if v else b.iptables
    return filter_rules(subprocess.check_output([tool, '-S'], timeout=3, text=True), v)


def filter_rules(text, v):
    lines = text.splitlines(keepends=True)
    # A failed or truncated listing is not evidence of an administrator ACL.
    if len(lines) < 3 or not all(re.fullmatch(rf'-P {name} (ACCEPT|DROP)\n', lines[i])
                                 for i, name in enumerate(('INPUT', 'FORWARD', 'OUTPUT'))):
        raise ValueError
    if not all(re.fullmatch(r'-(?:N \S+|A \S+(?: .+)?)\n', row) for row in lines[3:]):
        raise ValueError
    chain = f'-A {prefix[v]}-user-input '
    other = ''.join(row for row in lines if not row.startswith(chain))
    if ''.join(lines) == '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n' or \
            digest(''.join(lines).encode()) == stopped[v]:
        return None
    require(digest(other.encode()) == active[v])
    return tuple(row.rstrip('\n') for row in lines if row.startswith(chain))


def check_defaults(data, expected):
    # ufw-init sources shell assignments, the Python backend ignores some of
    # them (e.g. leading whitespace). Both must see exactly the same policy.
    seen = {}
    for line in data.decode().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key, sep, value = line.partition('=')
        require(sep and key in expected and key not in seen)
        require(value in (expected[key], '"' + expected[key] + '"'))
        seen[key] = expected[key]
    require(seen == expected)


def policy(b):
    require(b.use_ipv6())
    config = file(root / 'ufw.conf')
    defaults = file(Path('/etc/default/ufw'))
    check_defaults(defaults, dict(IPV6='yes', DEFAULT_INPUT_POLICY='DROP', DEFAULT_OUTPUT_POLICY='ACCEPT',
                                  DEFAULT_FORWARD_POLICY='DROP', DEFAULT_APPLICATION_POLICY='SKIP',
                                  MANAGE_BUILTINS='no', IPT_SYSCTL='/etc/ufw/sysctl.conf', IPT_MODULES=''))
    check_defaults(config, dict(ENABLED='yes' if b.is_enabled() else 'no', LOGLEVEL='low'))
    require(config.splitlines().count(b'ENABLED=yes' if b.is_enabled() else b'ENABLED=no') == 1)
    data = [config.replace(b'ENABLED=yes', b'ENABLED=no'), defaults, file(root / 'sysctl.conf')]
    for base in ('before', 'after'):
        for suffix in ('.init', '.rules', '6.rules'):
            name = base + suffix
            contents = file(root / name)
            stock = (package / ('' if suffix == '.init' else 'iptables') / name).read_bytes()
            if b.is_enabled() and suffix.endswith('.rules'):
                # Preserve existing comments but pin them in the transaction digest.
                def entries(text):
                    return [line for line in text.splitlines() if line.strip() and not line.startswith(b'#')]
                require(entries(contents) == entries(stock))
            else:
                require(contents == stock)
            data.append(contents)
    # get_profiles silently picks the last definition of a duplicate name.
    used = {r.dapp.casefold() for r in b.get_rules() if r.dapp}
    definitions = []
    for path in sorted((root / 'applications.d').iterdir()):
        raw = file(path)
        data.extend((path.name.encode(), raw))
        if used:
            profiles = configparser.RawConfigParser()
            profiles.read_string(raw.decode())
            definitions.extend(name.casefold() for name in profiles.sections())
    require(all(definitions.count(name) == 1 for name in used))
    return digest(b'\0'.join(data))


def loaded(rows):
    return tuple(tuple(line for r in rows[v] for line in r.lines(v)) for v in versions)


class State(NamedTuple):
    enabled: bool
    saved: tuple
    tables: tuple


def hooks():
    # Fail2ban independently updates its sets, ports and bans; do not capture
    # or replay them as part of the UFW transaction.
    data = subprocess.check_output(['nft', '-j', 'list', 'chains'], timeout=3)
    items = json.loads(data)['nftables']
    if not isinstance(items, list) or not items or items[0]['metainfo']['json_schema_version'] != 1:
        raise ValueError
    for item in items[1:]:
        chain = item['chain']
        if not all(isinstance(chain[k], str) and chain[k] for k in ('family', 'table', 'name')):
            raise ValueError
        if not {'type', 'hook', 'prio', 'policy'}.intersection(chain):
            continue
        if (not isinstance(chain['hook'], str) or not chain['hook'] or type(chain['prio']) is not int
                or not isinstance(chain['type'], str) or chain['policy'] not in ('accept', 'drop')):
            raise ValueError
        if (chain['family'], chain['table']) == ('inet', 'f2b-table'):
            require(chain['hook'] == 'input' and chain['policy'] == 'accept')
        else:
            require(chain['family'] in ('ip', 'ip6') and chain['table'] == 'filter'
                    and chain['hook'] in ('input', 'output', 'forward') and chain['prio'] == 0
                    and chain['name'] == chain['hook'].upper() and chain['type'] == 'filter')


def origin():
    ids = [(s.st_dev, s.st_ino, s.st_ctime_ns) for s in (path.lstat() for path in users)]
    return digest(repr(ids).encode())


def preflight():
    # As in install.sh: prove this kernel/package can both start and stop
    # the expected filter BEFORE enabling a previously inactive firewall.
    probe = r"""
import gettext, json, os, shutil, subprocess, sys
from pathlib import Path
if os.getpid() != 1 or os.getuid() or os.readlink('/proc/self/ns/net') == sys.argv[1]:
    sys.exit(1)
for path in ('/run', '/var', '/tmp', '/etc/default', '/etc/ufw'):
    subprocess.run(['mount', '-t', 'tmpfs', '-o', 'mode=755', 'tmpfs', path], check=True)
Path('/etc/default/ufw').write_text('IPV6=yes\nDEFAULT_INPUT_POLICY=DROP\nDEFAULT_OUTPUT_POLICY=ACCEPT\n'
    'DEFAULT_FORWARD_POLICY=DROP\nDEFAULT_APPLICATION_POLICY=SKIP\nMANAGE_BUILTINS=no\n'
    'IPT_SYSCTL=/etc/ufw/sysctl.conf\nIPT_MODULES=\n')
Path('/etc/ufw/sysctl.conf').touch()
Path('/etc/ufw/applications.d').mkdir()
for name in ('ufw.conf', 'before.init', 'after.init'):
    shutil.copy('/usr/share/ufw/' + name, '/etc/ufw/')
for path in Path('/usr/share/ufw/iptables').glob('*.rules'):
    shutil.copy(path, '/etc/ufw/')
sys.argv[0] = '/usr/sbin/ufw'
gettext.install('ufw')
from ufw.frontend import UFWFrontend, parse_command
ui = UFWFrontend(False)
def tables():
    return [subprocess.check_output([tool, '-S'], text=True)
            for tool in (ui.backend.iptables, ui.backend.ip6tables)]
ui.set_rule(parse_command([sys.argv[0], 'allow', '80/tcp']).data['rule'], 'both')
ui.set_enabled(True)
enabled = tables()
ui.set_enabled(False)
print(json.dumps([enabled, tables()]))
"""
    enabled, disabled = json.loads(subprocess.check_output([
        '/usr/bin/unshare', '-Urmpnf', '--mount-proc', '--propagation', 'private',
        sys.executable, '-IB', '-c', probe, os.readlink('/proc/self/ns/net')],
        env={'PATH': os.environ['PATH'], 'LC_ALL': 'C'}, timeout=12))
    for v in versions:
        require(filter_rules(enabled[v], v) == tuple(Rule('80').lines(v)))
        require(filter_rules(disabled[v], v) is None)


def observe(target):
    hooks()
    ui = UFWFrontend(False)
    b = ui.backend
    stamp = policy(b)
    saved = tuple(file(path) for path in users)
    b.caps = {'limit': {'4': True, '6': True}}
    rows = tuple(rules(b, v, target) for v in versions)
    for v in versions:
        require((not rows[v] and saved[v] == empty[v]) or saved[v] == render(b, v, rows[v]))
    tables = tuple(live(b, v) for v in versions)
    return ui, stamp, rows, State(b.is_enabled(), saved, tables)


def relevant(r, target):
    return r.proto == 'tcp' and r.port in ('22', target)


def classify(rows, target, peer):
    public, main, scoped, legacy = [], [], [], []
    for v in versions:
        for r in rows[v]:
            if not relevant(r, target):
                require(not r.tag.startswith('XKIT:ssh'))
                continue
            if r.src:
                require('/' not in r.src)
                src = address(r.src)
                require(not r.app and (not peer or src == peer))
                if r.port == '22':
                    scoped.append(r)
                else:
                    require(re.fullmatch('XKIT:ssh-[a-zA-Z0-9]{6}', r.tag))
                    legacy.append(r)
            elif r.port == '22':
                public.append((v, r))
            else:
                main.append((v, r))
    require(len(legacy) <= 1)
    if public:
        require(public == [(v, public[0][1]) for v in versions] and not scoped)
        if not main:
            require(not public[0][1].tag)
            return ('legacy', legacy[0].src) if legacy else ('public', '')
    require(main and main == [(v, main[0][1]) for v in versions])
    token = main[0][1].tag.removeprefix('XKIT:ssh-')
    require(main[0][1].tag == 'XKIT:ssh-' + token)
    if public:
        require(re.fullmatch('[a-fA-F0-9]{24}', token))
        require(public[0][1].tag in ('', 'XKIT:ssh-bootstrap-' + token))
        return 'staged', ''
    require(re.fullmatch('[a-fA-F0-9]{24}|[a-zA-Z0-9]{6}', token) and not legacy
            and len(scoped) == 1 and scoped[0].tag == 'XKIT:ssh-fallback-' + token)
    return 'ready', scoped[0].src


def initial(rows, stamp, target, peer, owner, mode, stock, identity):
    if stock is not None:
        require(rows == ((), ()))
        kind, found = 'inactive', ''
    else:
        kind, found = classify(rows, target, peer)
    if kind not in ('public', 'legacy', 'inactive'):
        return kind, {}, found
    # Keep only the SSH positions and a digest; never replay an arbitrary ACL
    # supplied by the caller. Rebuild the rest from the current, verified files.
    positions = [[[i, r.app, r.tag] for i, r in enumerate(group) if relevant(r, target)]
                 for group in rows]
    key = digest(repr((stamp, rows, target, peer, owner, mode, stock, identity)).encode())
    source = digest(repr((stamp, rows, target, stock, identity)).encode())
    return kind, dict(kind=kind, positions=positions, stamp=key, stock=stock, origin=identity, source=source), found


def original(rows, snap, target, peer):
    if snap['kind'] == 'inactive':
        return (), ()
    base = []
    for v in versions:
        group = [r for r in rows[v] if not relevant(r, target)]
        for i, app, tag in snap['positions'][v]:
            require(0 <= i <= len(group) and app in ('', 'OpenSSH'))
            if tag:
                require(not app and v == int(':' in peer))
                group.insert(i, Rule(target, src=peer, tag=tag))
            else:
                group.insert(i, Rule('22', app=app))
        base.append(tuple(group))
    return tuple(base)


def plan(b, base, target, peer, owner, stock):
    # Each edge changes exactly one file OR one live rule. Reverse traversal
    # restores 22 first, even if a writer died between persistence and netlink.
    groups = [list(group) for group in base]
    saved = [render(b, v, groups[v]) for v in versions]
    actions = []
    if stock is not None:
        for v in versions:
            if stock[v]:
                saved[v] = empty[v]
        states = [State(False, tuple(saved), off)]
        for v in versions:
            groups[v].extend([Rule('22', tag='XKIT:ssh-bootstrap-' + owner),
                              Rule(target, tag='XKIT:ssh-' + owner),
                              Rule('80', tag='XKIT:http-' + owner),
                              Rule('443', tag='XKIT:https-' + owner)])
            saved[v] = render(b, v, groups[v])
            actions.append(('file', v))
            states.append(State(False, tuple(saved), off))
        actions.append(('enable',))
        states.append(State(True, tuple(saved), loaded(groups)))
    else:
        states = [State(True, tuple(saved), loaded(groups))]

    def change(v, rule, add=True):
        group = groups[v]
        index = len(group) if add else group.index(rule)
        position = 1 + sum(len(tuple(r.lines(v))) for r in group[:index])
        if add:
            group.append(rule)
        else:
            group.pop(index)
        saved[v] = render(b, v, group)
        actions.append(('file', v))
        states.append(State(True, tuple(saved), states[-1].tables))
        actions.append(('live', v, rule, add, position))
        states.append(State(True, tuple(saved), loaded(groups)))

    if stock is None:
        for v in versions:
            change(v, Rule(target, tag='XKIT:ssh-' + owner))
    staged = len(actions)
    family = int(':' in peer)
    change(family, Rule('22', src=peer, tag='XKIT:ssh-fallback-' + owner))
    for r in base[family]:
        if relevant(r, target) and r.port == target:
            change(family, r, False)
    for v in versions:
        old, = [r for r in groups[v] if not r.src and relevant(r, target) and r.port == '22']
        change(v, old, False)
    return states, actions, staged


def replace(v, before, after):
    path = users[v]
    fd, temp = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(fd, stat.S_IMODE(path.stat().st_mode))
            f.write(after)
            f.flush()
            os.fsync(fd)
        require(file(path) == before)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def apply(ui, action, before, after, reverse):
    if action == ('enable',):
        ui.do_action('disable' if reverse else 'enable', '', '', True)
        return
    operation, v, *args = action
    if operation == 'file':
        replace(v, before.saved[v], after.saved[v])
        return
    rule, add, position = args
    tool = ui.backend.ip6tables if v else ui.backend.iptables
    chain = prefix[v] + '-user-input'
    flags = ['-I', chain, str(position)] if add != reverse else ['-D', chain]
    # format_rule() is used only for our simple TCP rules or literal OpenSSH.
    subprocess.run([tool, *flags, *rule.native(v).format_rule().split()], check=True, timeout=3)


def transition(op, snap, target, peer, owner, mode):
    ui, stamp, current, state = observe(target)
    base = original(current, snap, target, peer)
    stock = snap['stock']
    kind, expected, _ = initial(base, stamp, target, peer, owner, mode, stock, snap['origin'])
    require(kind in (('legacy',) if mode == 'legacy' else ('public', 'inactive')) and snap == expected)
    states, actions, staged = plan(ui.backend, base, target, peer, owner, stock)
    if kind == 'inactive' and op == 'rollback' and state not in states:
        # enable/disable updates ufw.conf and the two families separately.
        full = states[staged]
        require(state.saved == full.saved and all(state.tables[v] in (None, full.tables[v]) for v in versions))
        states[staged] = state
    pos = states.index(state)
    if op == 'prepare':
        require(pos == 0 and origin() == snap['origin'])
        if kind == 'inactive':
            preflight()
        goal, result = staged, 'staged'
    elif op == 'commit':
        require(pos >= staged)
        goal, result = len(actions), 'ready'
    else:
        goal, result = 0, kind
    reverse = op == 'rollback'
    while True:
        ui, check, _, actual = observe(target)
        require(check == stamp and actual == states[pos])
        if pos == goal:
            return result, snap, ''
        nxt = pos - 1 if reverse else pos + 1
        apply(ui, actions[min(pos, nxt)], actual, states[nxt], reverse)
        pos = nxt


class RollbackBusy(Exception):
    pass


def lock_writer(lock, op):
    deadline = time.monotonic() + 5
    while True:
        try:
            fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError as e:
            if op != 'rollback' or e.errno not in (errno.EAGAIN, errno.EACCES):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RollbackBusy from e
            time.sleep(min(0.1, remaining))


def main():
    args = json.load(sys.stdin)
    op, mode, owner, port = (args[key] for key in ('op', 'mode', 'owner', 'port'))
    require(type(port) is int and 10000 <= port <= 65535 and port not in (10250, 62789))
    require(mode in ('fresh', 'legacy', 'audit') and op in ('inspect', 'prepare', 'commit', 'rollback'))
    require(re.fullmatch('[a-fA-F0-9]{24}', owner) or mode == 'audit' and owner == '')
    target = str(port)
    peer = '' if mode == 'audit' and not args['peer'] else address(args['peer'])
    if op != 'inspect':
        require(mode != 'audit')
        with open('/run/ufw.lock', 'a') as lock:
            lock_writer(lock, op)
            return transition(op, args['snapshot'], target, peer, owner, mode)
    try:
        lock = open('/run/ufw.lock', 'rb')
        fcntl.lockf(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except FileNotFoundError:
        pass
    try:
        _, stamp, rows, state = observe(target)
        require(state.tables == (loaded(rows) if state.enabled else off))
        stock = None if state.enabled else [state.saved[v] == empty[v] for v in versions]
        kind, snap, found = initial(rows, stamp, target, peer, owner, mode, stock, origin())
        return kind, snap, found if not peer else ''
    except CustomPolicy:
        return 'custom', {}, ''


try:
    # UFW warnings and errors can include the full administrative ACL.
    output = os.dup(1)
    with open(os.devnull, 'wb') as null:
        os.dup2(null.fileno(), 2)
        os.dup2(null.fileno(), 1)
    kind, snapshot, found = main()
    os.write(output, json.dumps(dict(kind=kind, snapshot=snapshot, peer=found)).encode() + b'\n')
except RollbackBusy:
    sys.exit(os.EX_TEMPFAIL)
except BaseException:
    sys.exit(1)
