"""One SSH session owns the undo log. Neither EOF nor a deadline is a vote."""
import fcntl
import ipaddress
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time

VOTE_TIMEOUT = 45
OWNER = 'XKIT:node-tunnel'
PUBLIC = {'443/udp ALLOW IN Anywhere': '0.0.0.0/0',
          '443/udp (v6) ALLOW IN Anywhere (v6)': '::/0'}


def require(ok):
    if not ok:
        raise RuntimeError('unconfirmed UFW state')


def run(*args):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, timeout=5, check=True)
    require(not p.stderr.strip())
    return p.stdout


def parse(text, numbered=False):
    head, *lines = text.splitlines()
    require(head == 'Status: active')
    meta, rules = [], []
    for line in lines:
        if ' '.join(line.split()) in ('', 'To Action From', '-- ------ ----'):
            continue
        if not numbered and line.startswith(('Default:', 'Logging:', 'New profiles:')):
            meta.append(line)
            continue
        if numbered:
            m = re.fullmatch(r'\[ *(\d+)\]\s+(.+)', line)
            if not m or m[1] != str(len(rules)+1):
                raise RuntimeError('invalid numbering')
            line = m[2]
        body, _, comment = line.partition('#')
        rules.append((' '.join(body.split()), comment.strip()))
    return meta, rules


def snapshot():
    text = run('ufw', 'status', 'verbose')
    state = parse(text)
    numbered = run('ufw', 'status', 'numbered')
    require(parse(numbered, True)[1] == state[1])
    return state, text, numbered


# The isolated UFW frontend must take the same snapshot under its own lock.
INVENTORY = r'''
import json, subprocess


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError('duplicate inventory key')
    return obj


def addresses():
    # A scope filter can leave empty records in iproute2 JSON. Keep the same
    # complete snapshot as Doctor, including loopback and link-local entries.
    p = subprocess.run(['ip', '-j', 'addr', 'show', 'up'],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=4, check=True)
    links = json.loads(p.stdout, object_pairs_hook=unique)
    if p.stderr.strip() or not isinstance(links, list):
        raise ValueError('invalid IP inventory')
    # Lifetimes count down even on an unchanged interface.
    for link in links:
        for addr in link['addr_info']:
            addr.pop('valid_life_time', None)
            addr.pop('preferred_life_time', None)
    return links
'''
helpers = {}
exec(INVENTORY, helpers)
addresses = helpers['addresses']


class InventoryChanged(RuntimeError):
    pass


def check_inventory(inventory):
    try:
        if addresses() == inventory:
            return
    except Exception as e:
        raise InventoryChanged() from e
    raise InventoryChanged()


def vote(text, decision, inventory):
    check_inventory(inventory)
    print(json.dumps(dict(connection=os.environ['SSH_CONNECTION'], inventory=json.dumps(inventory),
                          ufw=text)), flush=True)
    require(select.select([sys.stdin], [], [], VOTE_TIMEOUT)[0])
    require(os.read(0, 64) == decision + b'\n')
    check_inventory(inventory)


def rule_files():
    # UFW locks even read-only status commands while waiting at the prompt.
    # Pin both ordered rulesets before status, then check for drift under that lock.
    identity = {}
    for path in ('/etc/ufw/user.rules', '/etc/ufw/user6.rules'):
        st = os.lstat(path)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o022)
        identity[path] = {k: getattr(st, k) for k in
                          ('st_dev', 'st_ino', 'st_size', 'st_ctime_ns', 'st_mtime_ns', 'st_mode', 'st_uid')}
    return identity


def remove(index, state, after, log, inventory):
    files = rule_files()
    require(snapshot()[0] == state)
    with subprocess.Popen(['ufw', 'delete', str(index+1)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as p:
        try:
            if p.stdout is None:
                raise RuntimeError('missing UFW prompt')
            buf = b''
            end = time.monotonic() + 6
            while not buf.rstrip().endswith(b'(y|n)?'):
                left = end - time.monotonic()
                require(left > 0 and select.select([p.stdout], [], [], left)[0])
                chunk = os.read(p.stdout.fileno(), 1024)
                require(chunk and len(buf) < 4096)
                buf += chunk
            require(' '.join(buf.decode().split()) ==
                    "Deleting: allow 443/udp comment 'XKIT:node-tunnel' Proceed with operation (y|n)?")
            if inventory is not None:
                check_inventory(inventory)
            require(rule_files() == files)
            # Never undo an external deletion made while waiting for the prompt.
            # Once we answer, even a nonzero command may have changed the rule.
            log.append((state, after, index))
            p.communicate(b'y\n', timeout=6)
            require(p.returncode == 0)
        finally:
            if p.poll() is None:
                p.kill()


def v6(rule):
    for field in rule[0].split():
        if field == '(v6)':
            return True
        try:
            if ipaddress.ip_network(field, strict=False).version == 6:
                return True
        except ValueError:
            pass
    return False


# A CLI child would deadlock on our lock. Load the frontend only after locking:
# its backend caches rules at construction. Bound lock waits in a separate process.
NATIVE_UFW = INVENTORY + r'''
import gettext, json, os, sys
from ufw.frontend import UFWFrontend, parse_command
from ufw.util import create_lock, release_lock

sys.argv[0] = '/usr/sbin/ufw'
gettext.install('ufw')
files, verbose, numbered, commands, write, inventory = json.load(sys.stdin)
lock = create_lock(lockfile='/run/ufw.lock', dryrun=False)
if lock is None:
    raise RuntimeError('missing UFW lock')
try:
    ui = UFWFrontend(False)
    actions = []
    for args in commands:
        pr = parse_command([sys.argv[0], *args])
        family = 'v6' if '::/0' in args else 'v4'
        if pr.dryrun or pr.force or pr.action != 'allow' or pr.data['iptype'] != family:
            raise RuntimeError('unsupported UFW rule')
        actions.append((pr.action, pr.data['rule'], family, pr.force))
    for action, expected in [('status-verbose', verbose), ('status-numbered', numbered)]:
        if ui.do_action(action, '', '', False) + '\n' != expected:
            raise RuntimeError('UFW status changed')
    if write and inventory is not None and addresses() != inventory:
        raise RuntimeError('IP inventory changed')
    for path, identity in files.items():
        st = os.lstat(path)
        if any(getattr(st, k) != v for k, v in identity.items()):
            raise RuntimeError('UFW rules changed')
    if write:
        action, = actions
        # A concurrent writer may already have restored the very same row.
        print('writing', flush=True)
        ui.do_action(*action)
finally:
    release_lock(lock)
print('ok')
'''


class WriteNotStarted(RuntimeError):
    pass


def native_ufw(files, verbose, numbered, commands, write=False, inventory=None):
    try:
        p = subprocess.run(['/usr/bin/python3', '-I', '-c', NATIVE_UFW],
                           input=json.dumps([files, verbose, numbered, commands, write, inventory]).encode(),
                           capture_output=True, timeout=6, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        if write and not (getattr(error, 'stdout', None) or b'').startswith(b'writing\n'):
            raise WriteNotStarted() from error
        raise
    require(p.stdout == (b'writing\nok\n' if write else b'ok\n'))


def undo_command(rows, index):
    rule = rows[index]
    network = PUBLIC[rule[0]]
    # Insert at the original position, or append within this family only.
    prefix = []
    if index+1 < len(rows) and v6(rows[index+1]) == v6(rule):
        prefix = ['insert', str(index+1)]
    return prefix + ['allow', 'proto', 'udp', 'from', network, 'to', network,
                     'port', '443', 'comment', OWNER]


def restore(log, initial, inventory, guard):
    attempted6 = None
    try:
        for before, after, index in reversed(log):
            if guard is not None:
                check_inventory(inventory)
            files = rule_files()
            current, text, numbered = snapshot()
            if current == before:  # refusal or a failed command with no effect
                continue
            require(current == after)
            if v6(before[1][index]):
                attempted6 = index, before, after
            native_ufw(files, text, numbered, [undo_command(before[1], index)],
                       write=True, inventory=guard)
            require(snapshot()[0] == before)
            if guard is not None:
                check_inventory(inventory)
        require(snapshot()[0] == initial)
        check_inventory(inventory)
    except BaseException as error:
        # A failed write or status read does not prove the ALLOW is absent.
        if attempted6 is not None and not isinstance(error, WriteNotStarted):
            index, before, after = attempted6
            unsafe = isinstance(error, InventoryChanged)
            try:
                check_inventory(inventory)
            except InventoryChanged:
                unsafe = True
            if snapshot()[0] != before:
                raise
            try:
                check_inventory(inventory)
            except InventoryChanged:
                unsafe = True
            if unsafe:
                remove(index, before, after, [], None)
                require(snapshot()[0] == after)
        raise


def interrupted(*_):
    raise InterruptedError()


def repair():
    files = rule_files()
    state, text, numbered = snapshot()
    todo = [i for i, (body, tag) in enumerate(state[1]) if body in PUBLIC and tag == OWNER]
    require(todo and len({state[1][i][0] for i in todo}) == len(todo))
    # Prove both families can be parsed and inspected before the first deletion.
    native_ufw(files, text, numbered, [undo_command(state[1], i) for i in todo])
    initial, inventory = state, addresses()
    vote(text, b'apply', inventory)
    guard = inventory if any(v6(state[1][i]) for i in todo) else None
    log = []
    try:
        for i in reversed(todo):
            meta, rows = state
            after = meta, rows[:i] + rows[i+1:]
            remove(i, state, after, log, inventory)
            check_inventory(inventory)
            state, text, _ = snapshot()
            require(state == after)
        vote(text, b'commit', inventory)
        require(snapshot()[0] == state)
        check_inventory(inventory)
    except BaseException as error:
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        if guard is not None and isinstance(error, InventoryChanged):
            raise
        restore(log, initial, inventory, guard)
        print('rolled-back', file=sys.stderr, flush=True)
        raise
    print('committed', flush=True)


if __name__ == '__main__':
    os.environ['LC_ALL'] = 'C'
    # SSH closure delivers EOF; survive hangup long enough to compensate.
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupted)
    with open('/run/xkit-node-ufw.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        repair()