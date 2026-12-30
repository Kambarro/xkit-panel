# Invoked with /usr/bin/python3 -ISB. No shell, PATH, network or panel state
# is needed to compensate a pending exchange, including after a reboot.
import ctypes
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import time

RESOLV = '/etc/resolv.conf'
DIR = '/etc/xkit-dns'
STATE = DIR + '/state'
SLOT = DIR + '/slot'
LOCK = '/var/lib/xkit-panel/panel.db.restore.lock'
RUN = '/usr/bin/systemd-run'
CTL = '/usr/bin/systemctl'
SYSTEM = '/etc/systemd/system'
WANTS = SYSTEM + '/multi-user.target.wants'
UNIT = 'xkit-dns-recovery.service'
GUARD = DIR + '/guard.py'
OPTIONS = 'options timeout:1 attempts:2'
WINDOW = 90


def require(ok):
    if not ok:
        raise ValueError('unsafe DNS state')


def exists(path):
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False


def trusted(path, private=False):
    s = os.lstat(path)
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & (0o077 if private else 0o022))


def read(path, mode=None, limit=8192):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_size <= limit)
        if mode is not None:
            require(s.st_uid == s.st_gid == 0 and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == mode)
            require(not os.listxattr(fd))
        data = f.read(limit + 1)
        require(len(data) <= limit and os.path.samestat(s, os.lstat(path)))
        return data.decode('ascii')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def machine():
    value = read('/etc/machine-id').strip()
    require(re.fullmatch('[a-f0-9]{32}', value) and value != '0'*32)
    return digest(value)


def identity(path):
    s = os.lstat(path)
    # Device numbers can change across boots. The slot is on the same filesystem.
    return [s.st_ino, s.st_mtime_ns, digest(read(path, 0o644))]


def address(text):
    ip = ipaddress.ip_address(text)
    require('%' not in text and not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified))
    require(not getattr(ip, 'ipv4_mapped', None) and not (ip.version == 4 and ip.packed[0] in (0, 255)))
    return str(ip)


def servers(data):
    result = []
    for line in data.splitlines():
        if not line.strip(' \t') or line == OPTIONS:
            continue
        match = re.fullmatch(r'nameserver[ \t]+([a-fA-F0-9:.]+)[ \t]*', line)
        require(match)
        result.append(address(match[1]))
    require(1 <= len(result) <= 3 and len(set(result)) == len(result) and data.count(OPTIONS) <= 1)
    return result


def inventory(data):
    out = []
    for line in data.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == 'nameserver' and '%' not in fields[1]:
            try:
                out.append(str(ipaddress.ip_address(fields[1])))
            except ValueError:
                pass
    return out[:3]


def manager():
    for path, owner in (('/run/NetworkManager', 'networkmanager'), ('/run/systemd/netif/leases', 'dhcp'),
                        ('/etc/netplan', 'netplan'), ('/run/netplan', 'netplan'), ('/run/resolvconf', 'resolvconf'),
                        ('/run/cloud-init', 'provider'), ('/run/systemd/resolve', 'systemd-resolved'),
                        ('/run/dhclient.pid', 'dhcp'), ('/var/lib/dhcp', 'dhcp')):
        if exists(path) and (not os.path.isdir(path) or os.listdir(path)):
            return owner
    # DHCP clients can be started by ifup or a provider hook, without a unit.
    for pid in os.listdir('/proc'):
        if pid.isdigit():
            try:
                with open('/proc/'+pid+'/comm', 'rb') as f:
                    if f.read(64).strip() in (b'dhclient', b'udhcpc', b'dhcpcd', b'dhcpcd5'):
                        return 'dhcp'
            except (FileNotFoundError, ProcessLookupError):
                continue
    units = {'NetworkManager': 'networkmanager', 'systemd-resolved': 'systemd-resolved',
             'systemd-networkd': 'networkd', 'dhcpcd': 'dhcp', 'dhclient': 'dhcp',
             'resolvconf': 'resolvconf', 'connman': 'other'}
    for name, owner in units.items():
        state = subprocess.check_output([CTL, 'show', '-p', 'ActiveState', '--value', name+'.service'],
                                        timeout=1, stderr=subprocess.DEVNULL).strip()
        if state != b'inactive':
            return owner if state == b'active' else 'unknown'
    return ''


def inspect():
    result = dict(owner='unknown', writable=False, current=[], state='idle', reason='unsupported')
    try:
        trusted('/etc')
        if os.path.islink(RESOLV):
            target = os.path.normpath(os.path.join('/etc', os.readlink(RESOLV)))
            for directory, owner in (('/run/systemd/resolve', 'systemd-resolved'), ('/run/NetworkManager', 'networkmanager'),
                                     ('/run/resolvconf', 'resolvconf'), ('/usr/lib/systemd', 'systemd-resolved')):
                if target.startswith(directory+'/') and os.path.basename(target) in ('resolv.conf','stub-resolv.conf','resolv.conf.stub'):
                    result['owner'] = owner
                    if os.path.dirname(target) == directory:
                        result['current'] = inventory(read(target))
            return result
        data = read(RESOLV)
        result['current'] = inventory(data)
        for marker, owner in (('networkmanager','networkmanager'), ('netplan','netplan'), ('systemd-resolved','systemd-resolved'),
                              ('dhcp','dhcp'), ('dhclient','dhcp'), ('cloud-init','provider'), ('provider','provider'), ('resolvconf','resolvconf')):
            if marker in data.lower():
                result['owner'] = owner
                return result
        if any(ip in ('127.0.0.53','127.0.0.54') for ip in result['current']):
            result['owner'] = 'systemd-resolved'
            return result
        ids = identity(RESOLV)
        require(data == read(RESOLV, 0o644) and ids == identity(RESOLV))
        result['current'] = servers(data)
        require(not os.path.ismount(RESOLV) and os.stat('/etc').st_dev == os.stat(RESOLV).st_dev)
        with open('/proc/self/mountinfo') as f:
            require(not any(line.split()[4] == RESOLV for line in f))
        owner = manager()
        if owner:
            result['owner'] = owner
            return result
        # Reject split NSS, several non-loopback interfaces and provider-managed DHCP.
        hosts = [x.partition('#')[0].split() for x in read('/etc/nsswitch.conf').splitlines() if x.strip().startswith('hosts:')]
        require(hosts in ([['hosts:', 'files', 'dns']], [['hosts:', 'dns']]))
        with open('/proc/net/dev') as f:
            require(len([x for x in f if ':' in x and x.split(':')[0].strip() != 'lo']) <= 1)
        if exists('/etc/network/interfaces'):
            require(not re.search(r'\b(dhcp|dns-|source)', read('/etc/network/interfaces')))
        machine()
        result.update(owner='file', reason='recovery_unavailable')
        for path in ('/etc/systemd', SYSTEM, WANTS, '/run', '/run/systemd', '/run/systemd/system',
                     '/var', '/var/lib', '/var/lib/xkit-panel'):
            trusted(path)
        for directory in (SYSTEM, '/run/systemd/system', '/usr/lib/systemd/system'):
            require(not exists(directory+'/'+UNIT+'.d'))
        if exists(SYSTEM+'/'+UNIT):
            require(read(SYSTEM+'/'+UNIT, 0o644) == SERVICE)
        if exists(WANTS+'/'+UNIT):
            require(os.readlink(WANTS+'/'+UNIT) == '../'+UNIT and exists(SYSTEM+'/'+UNIT))
        if exists(DIR):
            trusted(DIR, True)
            if exists(GUARD) and sys.argv[0] == '-c' and hasattr(sys, 'orig_argv'):
                require(read(GUARD, 0o600, 65536) == sys.orig_argv[-1])
        require(os.geteuid() == 0 and os.access(RESOLV, os.W_OK) and os.access(RUN, os.X_OK) and hasattr(ctypes.CDLL(None), 'renameat2'))
        require(not os.statvfs('/etc').f_flag & os.ST_RDONLY and os.access('/etc', os.W_OK))
        result.update(writable=True, reason='', stamp=digest([ids, machine(), os.stat(RESOLV).st_ctime_ns]))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return result



# The service is dormant unless an exchange was interrupted. The transient
# watchdog and boot recovery use the same code, independent of the panel binary.
SERVICE = """[Unit]
Description=XKIT pending resolver recovery
After=local-fs.target
Before=xkit-panel.service
ConditionPathExists=/etc/xkit-dns/slot
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -ISB /etc/xkit-dns/guard.py recover
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
"""


def sync(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, mode=0o600, replace=False):
    directory = os.path.dirname(path)
    tmp = directory + '/.dns-' + os.urandom(12).hex()
    with open(tmp, 'x', encoding='ascii') as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    if replace:
        os.replace(tmp, path)
    else:
        os.link(tmp, path)
        os.unlink(tmp)
    sync(directory)
    require(read(path, mode, 65536) == data)


def install(source):
    if not exists(DIR):
        os.mkdir(DIR, 0o700)
        sync('/etc')
    trusted(DIR, True)
    for path, data, mode in ((GUARD, source, 0o600), (SYSTEM+'/'+UNIT, SERVICE, 0o644)):
        if not exists(path):
            write(path, data, mode)
        require(read(path, mode, 65536) == data)
    link = WANTS+'/'+UNIT
    if not exists(link):
        os.symlink('../'+UNIT, link)
        sync(WANTS)
    require(os.readlink(link) == '../'+UNIT)


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def boot():
    return read('/proc/sys/kernel/random/boot_id').strip()


def load():
    if not exists(DIR):
        return {}
    trusted(DIR, True)
    if not exists(STATE):
        require(not exists(SLOT))
        return {}
    state = json.loads(read(STATE, 0o600, 65536))
    require(state['machine'] == machine() and state['v'] == 1)
    require(state['state'] in ('staged','pending','confirmed','rolled_back') and
            ('pending' in state) == (state['state'] == 'pending'))
    return state


def save(state):
    state['updated'] = int(time.time())
    write(STATE, json.dumps(state), replace=True)
    require(load() == state)


def snapshot(state):
    r = inspect()
    if not state:
        return r
    r.update(state=state['state'], original=True, previous='previous' in state, updated_at=state['updated'])
    if 'pending' in state:
        p = state['pending']
        remaining = max(0, int(p['until']-now())) if p['boot'] == boot() else 0
        r.update(writable=False, remaining_seconds=remaining, proposed=servers(p['after']),
                 timeout_seconds=1 if OPTIONS in p['after'] else 5)
        if identity(RESOLV) != p['new'] or identity(SLOT) != p['old']:
            r.update(state='conflict', reason='external_change')
    elif state['current'] != identity(RESOLV):
        r.update(state='conflict', writable=False, reason='external_change')
    return r


def plan(req, state):
    r = snapshot(state)
    require(r['writable'])
    if req.get('restore'):
        require(req['restore'] in ('original','previous'))
        after = state[req['restore']]
    else:
        require(2 <= len(req['servers']) <= 3)
        after = ''.join('nameserver ' + address(ip) + '\n' for ip in req['servers']) + OPTIONS + '\n'
    r.update(proposed=servers(after), timeout_seconds=1 if OPTIONS in after else 5,
             stamp=digest([r['stamp'],state,after,req.get('restore','')]))
    require(after != read(RESOLV, 0o644))
    return r, after


def swap():
    # RENAME_EXCHANGE keeps the displaced inode, including a late foreign edit.
    require(ctypes.CDLL(None).renameat2(-100, RESOLV.encode(), -100, SLOT.encode(), 2) == 0)
    sync('/etc')
    sync(DIR)


def exchange(old, new):
    require(identity(RESOLV) == old and identity(SLOT) == new)
    swap()
    try:
        require(identity(SLOT) == old and identity(RESOLV) == new)
    except (ValueError, OSError):
        if identity(RESOLV) == new:
            swap()
        raise


def finish(state, commit):
    p = state['pending']
    if commit:
        require(inspect()['writable'] and identity(SLOT) == p['old'] and identity(RESOLV) == p['new'])
        require(p['boot'] == boot() and now() < p['until'])
        state.update(previous=p['before'], current=p['new'], state='confirmed')
        retired = p['old']
    else:
        if identity(RESOLV) == p['new']:
            exchange(p['new'], p['old'])
        require(identity(RESOLV) == p['old'] and identity(SLOT) == p['new'])
        state.update(current=p['old'], state='rolled_back')
        retired = p['new']
    state['retired'] = p['before'] if commit else p['after']
    del state['pending']
    save(state)
    if identity(SLOT) == retired:
        os.unlink(SLOT)
        sync(DIR)
    if len(sys.argv) == 2:
        print('system DNS: '+state['state'], file=sys.stderr)


def lock(path):
    if path == DIR:
        trusted(DIR, True)
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    else:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and not s.st_mode & 0o022)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def begin(job, state):
    path = '/run/xkit-dns-'+job
    req = json.loads(read(path, 0o600))
    os.unlink(path)
    r, after = plan(req, state)
    require(r['stamp'] == req['stamp'] and now() < req['expires'])
    require(re.fullmatch('[a-f0-9]{64}', req['vote']))
    before = read(RESOLV, 0o644)
    old = identity(RESOLV)
    # A completed journal can outlive cleanup of its private slot.
    if exists(SLOT):
        require(state and 'pending' not in state and read(SLOT, 0o644) in (state.get('previous'), state.get('retired')))
        os.unlink(SLOT)
    # Make the slot identifiable even if killed before recording its inode.
    staged = dict(state, state='staged', current=old, retired=after, v=1, machine=machine())
    staged.setdefault('original', before)
    save(staged)
    write(SLOT, after, 0o644)
    new = identity(SLOT)
    require(plan(req, state)[0]['stamp'] == r['stamp'] and now() < req['expires'])
    state = staged
    state.update(state='pending', pending=dict(old=old, new=new, before=before, after=after,
                 job=job, vote=req['vote'], boot=boot(), until=now()+WINDOW))
    save(state)
    exchange(old, new)
    print('system DNS: pending', file=sys.stderr)


def compensate(state):
    p = state['pending']
    # A foreign file cannot be fixed by retrying. Keep both the journal and
    # the displaced inode for inspection without a permanent restart loop.
    try:
        require(stat.S_ISREG(os.lstat(RESOLV).st_mode) and stat.S_ISREG(os.lstat(SLOT).st_mode))
        pair = identity(RESOLV), identity(SLOT)
        require(pair in ((p['new'], p['old']), (p['old'], p['new'])))
    except (ValueError, FileNotFoundError):
        print('system DNS: conflict; journal retained', file=sys.stderr)
        return
    finish(state, False)


def guard(job):
    # Keep the restore/update exclusion for the entire confirmation window.
    lock(LOCK)
    fd = lock(DIR)
    state = load()
    if 'pending' in state:
        if job == 'recover' or state['pending']['job'] == job:
            compensate(state)
        return
    if job == 'recover' or not exists('/run/xkit-dns-'+job):
        return
    begin(job, state)
    os.close(fd)
    while True:
        time.sleep(0.1)
        state = load()
        if 'pending' not in state:
            return
        if now() >= state['pending']['until']:
            lock(DIR)
            state = load()
            if 'pending' in state and state['pending']['job'] == job:
                compensate(state)
            return


def launch(req):
    fd = lock(LOCK)
    require(plan(req, load())[0]['stamp'] == req['stamp'])
    install(req.pop('source'))
    job = os.urandom(16).hex()
    path = '/run/xkit-dns-'+job
    req['expires'] = now()+8
    write(path, json.dumps(req))
    os.close(fd)
    try:
        # Only the random unit suffix is in argv, never a vote or an address.
        subprocess.run([RUN, '--quiet', '--collect', '--property=Type=exec', '--property=Restart=on-failure',
                        '--property=RestartSec=1', '--unit=xkit-dns-'+job, '/usr/bin/python3', '-ISB', GUARD, job],
                       check=True, timeout=4, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while now() < req['expires']:
            time.sleep(0.05)
            if exists(path):
                continue
            try:
                lock(DIR)
            except BlockingIOError:
                continue
            state = load()
            p = state.get('pending', {})
            require(p.get('job') == job)
            r = snapshot(state)
            require(r['state'] == 'pending')
            return r
    finally:
        if exists(path):
            os.unlink(path)
    raise ValueError('no acknowledgement')


def command(req):
    action = req['action']
    if action == 'apply':
        return launch(req)
    if action in ('confirm','rollback','vote'):
        lock(DIR)
        state = load()
        require(state['pending']['vote'] == req['vote'])
        if action == 'vote':
            require(state['pending']['boot'] == boot() and now() < state['pending']['until'])
            return snapshot(state)
        finish(state, action == 'confirm')
        return snapshot(state)
    state = load()
    if action == 'preview':
        return plan(req, state)[0]
    return snapshot(state)


if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) == 2:
        require(sys.argv[1] == 'recover' or re.fullmatch('[a-f0-9]{32}', sys.argv[1]))
        try:
            guard(sys.argv[1])
        except Exception:
            sys.exit('system DNS: recovery interrupted')
    else:
        try:
            result = command(json.load(sys.stdin))
        except Exception as e:
            result = inspect()
            reason = 'busy' if isinstance(e, BlockingIOError) else 'transaction_refused'
            result.update(state='error', writable=False, reason=reason)
        print(json.dumps(result))
