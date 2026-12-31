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
import socket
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
DEV1 = '7f5aae69ee0b3855ad8cfab0bf840e2445b734b4ae6c88d6891f0fd125410bf9'
DEV2 = 'ea1e32b7b76b1eaf71ce70eef2a69d37de12a682ba900204fd5a42e5de97b8b6'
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


def read(path, mode=None, limit=8192, encoding='ascii'):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_size <= limit)
        if mode is not None:
            require(s.st_uid == s.st_gid == 0 and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == mode)
            require(not os.listxattr(fd))
        data = f.read(limit + 1)
        require(len(data) <= limit and os.path.samestat(s, os.lstat(path)))
        return data.decode('latin1' if mode == 0o644 else encoding)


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


class Refused(ValueError):
    pass


def address(text):
    # Same public-unicast policy as the Go boundary (is_private also
    # classifies documentation ranges, differently across Python releases).
    if not isinstance(text, str) or '%' in text:
        raise Refused('invalid_servers')
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise Refused('invalid_servers')
    private = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10') if ip.version == 4 else ('fc00::/7',)
    if (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or
            getattr(ip, 'ipv4_mapped', None) or (ip.version == 4 and not 0 < ip.packed[0] < 224) or
            any(ip in ipaddress.ip_network(net) for net in private)):
        raise Refused('invalid_servers')
    return str(ip)


COMMENT = re.compile(r'(?:^|[ \t])[#;]')


def inventory(data, result):
    for line in data.split('\n'):
        fields = COMMENT.split(line, maxsplit=1)[0].split()
        if not fields or fields[0].lower() != 'nameserver':
            continue
        if len(fields) != 2 or fields[0] != 'nameserver':
            result['partial'] = True
        if len(fields) > 1:
            try:
                if '%' in fields[1]:
                    raise ValueError()
                result['current'].append(str(ipaddress.ip_address(fields[1])))
            except ValueError:
                result['partial'] = True


NAMESERVER = re.compile(r'nameserver[ \t]+([a-fA-F0-9:.]+)[ \t]*')


def parse(data):
    servers, options = [], {}
    require(not re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)', data))
    preserve = data.endswith('\n\n')
    for raw in data.rstrip('\n').split('\n'):
        line = raw.rstrip('\r')
        require(raw == line or raw == line+'\r')
        comment = COMMENT.search(line)
        if comment:
            preserve = True
            line = line[:comment.start()]
        if not line.strip(' \t'):
            preserve = True
            continue
        if line.startswith('options'):
            fields = line.split()
            if fields[0] != 'options' or len(fields) < 2 or options:
                raise Refused('unsupported_options')
            for field in fields[1:]:
                name, _, value = field.partition(':')
                bounds = {'timeout': (1, 30), 'attempts': (1, 5), 'ndots': (0, 15)}
                if (name not in bounds or name in options or not re.fullmatch('0|[1-9][0-9]?', value)
                        or not bounds[name][0] <= int(value) <= bounds[name][1]):
                    raise Refused('unsupported_options')
                options[name] = int(value)
            preserve |= line != OPTIONS
            continue
        match = NAMESERVER.fullmatch(line)
        require(match)
        servers.append(address(match[1]))
    if len(servers) > 16:
        raise Refused('too_many_servers')
    if not servers or len(set(servers)) != len(servers):
        raise Refused('invalid_servers')
    return servers, options.get('timeout', 5), preserve


def populated(path):
    return exists(path) and (not stat.S_ISDIR(os.lstat(path).st_mode) or bool(os.listdir(path)))


def system_output(args, data=None):
    return subprocess.check_output(args, input=data, timeout=2, stderr=subprocess.DEVNULL,
                                   env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})


def netplan_link(index, name):
    # Only the effective, merged plan. Never apply/generate or copy YAML to the journal.
    raw = system_output(['/usr/sbin/netplan', 'get', 'network'])
    require(len(raw) <= 65536)
    code = 'import sys,json,yaml; json.dump(yaml.safe_load(sys.stdin.buffer),sys.stdout)'
    net = json.loads(system_output(['/usr/bin/python3', '-IB', '-c', code], raw))
    require(net['version'] == 2 and set(net) <= {'version', 'renderer', 'ethernets'})
    ((ident, link),) = net['ethernets'].items()
    require(re.fullmatch(r'[a-zA-Z0-9_.-]+', ident) and link.get('set-name', ident) == name)
    require(link.get('renderer', net.get('renderer')) == 'networkd')
    require(all(link.get(k, False) is False for k in ('dhcp4', 'dhcp6', 'accept-ra')))
    require(not link.get('nameservers', {}).get('search') and not link.get('auth'))
    addresses = sorted(str(ipaddress.ip_interface(ip)) for ip in link['addresses'])
    dns = [str(ipaddress.ip_address(ip)) for ip in link.get('nameservers', {}).get('addresses', [])]
    require(addresses)
    ip = '/usr/sbin/ip' if exists('/usr/sbin/ip') else '/usr/bin/ip'
    device, = json.loads(system_output([ip, '-j', 'address', 'show', 'dev', name]))
    require(device['ifindex'] == index and device['ifname'] == name and 'UP' in device['flags'])
    configured = []
    for addr in device['addr_info']:
        if addr['scope'] == 'global':
            require(not any(addr.get(flag) for flag in ('dynamic','tentative','dadfailed','deprecated')))
            configured.append(addr['local']+'/'+str(addr['prefixlen']))
    require(sorted(configured) == addresses)
    match = link.get('match', {})
    require(set(match) <= {'name','macaddress'} and match.get('name', name) == name)
    if 'macaddress' in match:
        require(match['macaddress'].lower() == device['address'].lower())

    # Check the profile actually selected by networkd, not just a file on disk.
    runtime = '/run/systemd/netif/links/'+str(index)
    s = os.lstat(runtime)
    require(not s.st_mode & 0o022 and s.st_nlink == 1)
    if s.st_uid != 0:
        import pwd
        require(pwd.getpwuid(s.st_uid).pw_name == 'systemd-network')
    info = {}
    # Only LF separates records. Other control bytes must not hide a value.
    records = read(runtime, limit=65536)
    require(not re.search(r'[\x00-\x08\x0b-\x1f\x7f]', records))
    for line in records.split('\n'):
        if line.startswith('#') or not line:
            continue
        key, sep, value = line.partition('=')
        require(sep and key and key == key.strip() and key not in info)
        info[key] = value
    profile = '/run/systemd/network/10-netplan-'+ident+'.network'
    require(info['ADMIN_STATE'] == 'configured' and info['OPER_STATE'] == 'routable')
    require(info['NETWORK_FILE'] == profile)
    # networkd also writes an empty list as two quotes. Never unquote arbitrary input.
    require(info.get('NETWORK_FILE_DROPINS') in (None, '', '""'))
    require(not any(k.startswith('DHCP') and k.endswith('_ADDRESS') and v for k,v in info.items()))
    require(sorted(str(ipaddress.ip_address(ip)) for ip in info.get('DNS', '').split()) == sorted(dns))
    for directory in ('/etc/systemd/network', '/run/systemd/network',
                      '/usr/local/lib/systemd/network', '/usr/lib/systemd/network'):
        if exists(directory):
            trusted(directory)
            require(not any(x.endswith('.network.d') for x in os.listdir(directory)))
    s = os.lstat(profile)
    require(s.st_uid == 0 and not s.st_mode & 0o022 and s.st_nlink == 1)
    section, matched, static, supplied = '', False, [], []
    for line in read(profile, limit=65536).splitlines():
        line = line.strip()
        if not line or line.startswith(('#',';')):
            continue
        require(not line.endswith('\\'))
        if line.startswith('['):
            section = line
            continue
        key, sep, value = line.partition('=')
        require(sep and key == key.strip() and value == value.strip())
        if section == '[Match]':
            require((key == 'Name' and value == name) or
                    (key in ('MACAddress','PermanentMACAddress') and value.lower() == device['address'].lower()))
            matched = True
        if key in ('DHCP', 'IPv6AcceptRA', 'DHCPServer'):
            require(value in ('false','no','0'))
        if section == '[Network]' and key == 'Address':
            static.append(str(ipaddress.ip_interface(value)))
        if section == '[Network]' and key == 'DNS':
            supplied.extend(str(ipaddress.ip_address(ip)) for ip in value.split())
    require(matched and sorted(static) == addresses and sorted(supplied) == sorted(dns))
    return [ident, name, index, addresses, dns, match]


def manager(result):
    for path, owner in (('/run/NetworkManager', 'networkmanager'), ('/run/systemd/netif/leases', 'dhcp'),
                        ('/run/resolvconf', 'resolvconf'), ('/run/systemd/resolve', 'systemd-resolved'),
                        ('/run/dhclient.pid', 'dhcp'), ('/var/lib/dhcp', 'dhcp'), ('/var/lib/dhcpcd', 'dhcp')):
        if populated(path):
            result['owner'] = owner
            raise Refused('ownership_uncertain')
    # DHCP clients can be started by ifup or a provider hook, without a unit.
    for pid in os.listdir('/proc'):
        if pid.isdigit():
            try:
                with open('/proc/'+pid+'/comm', 'rb') as f:
                    if f.read(64).strip() in (b'dhclient', b'udhcpc', b'udhcpc6', b'dhcpcd', b'dhcpcd5'):
                        result['owner'] = 'dhcp'
                        raise Refused('managed')
            except (FileNotFoundError, ProcessLookupError):
                continue
    units = {'NetworkManager': 'networkmanager', 'systemd-resolved': 'systemd-resolved',
             'systemd-networkd': 'networkd', 'dhcpcd': 'dhcp', 'dhclient': 'dhcp',
             'resolvconf': 'resolvconf', 'connman': 'other'}
    # A running dispatcher with local hooks can rewrite the resolver even
    # when the selected .network file is static. Do not execute/guess hooks.
    hooks = '/etc/networkd-dispatcher'
    if populated(hooks):
        trusted(hooks)
        if any(populated(hooks+'/'+name) for name in os.listdir(hooks)):
            units['networkd-dispatcher'] = 'unknown'
    cloud = any(populated(p) for p in ('/run/cloud-init','/var/lib/cloud','/etc/cloud'))
    if cloud:
        result['owner'] = 'provider'
        marker = '/etc/cloud/cloud-init.disabled'
        trusted('/etc/cloud')
        s = os.lstat(marker)
        require(stat.S_ISREG(s.st_mode) and not s.st_uid and not s.st_mode & 0o022)
        require(not populated('/run/cloud-init') or (exists('/run/cloud-init/disabled') and
                not exists('/run/cloud-init/enabled')))
        for name in ('cloud-init-local','cloud-init','cloud-init-network','cloud-config','cloud-final'):
            units[name] = 'provider'
        result['owner'] = 'unknown'
    networkd = False
    for name, owner in units.items():
        state = subprocess.check_output([CTL, 'show', '-p', 'ActiveState', '--value', name+'.service'],
                                        timeout=1, stderr=subprocess.DEVNULL).strip()
        require(state in (b'inactive', b'active'))
        if state == b'active':
            if owner in ('networkd', 'networkmanager'):
                result['interface_manager'] = owner
            if owner != 'networkd':
                result['owner'] = owner
                raise Refused('ownership_uncertain' if owner == 'unknown' else 'managed')
            networkd = True
    links = [(i, n) for i, n in socket.if_nameindex() if n != 'lo']
    require(len(links) <= 1)
    plan = populated('/etc/netplan') or populated('/run/netplan') or (
        exists('/usr/lib/netplan') and any(x.endswith('.yaml') for x in os.listdir('/usr/lib/netplan')))
    if plan or networkd:
        result['owner'] = 'netplan' if plan else 'networkd'
        require(plan and networkd and len(links) == 1)
        for path in ('/etc/netplan','/run/netplan','/usr/lib/netplan'):
            if exists(path):
                trusted(path)
                for name in os.listdir(path):
                    if name.endswith('.yaml'):
                        s = os.lstat(path+'/'+name)
                        require(stat.S_ISREG(s.st_mode) and not s.st_uid and not s.st_mode & 0o022)
        config = netplan_link(*links[0])
        result['reorder_only'] = True
    else:
        require(not populated('/run/systemd/netif/links'))
        config = None
    nss = read('/etc/nsswitch.conf')
    hosts = [x.partition('#')[0].split() for x in nss.splitlines() if re.match(r'^\s*hosts\s*:', x, re.I)]
    require(hosts in ([['hosts:', 'files', 'dns']], [['hosts:', 'dns']]))
    if exists('/etc/network/interfaces'):
        require(not re.search(r'\b(dhcp|dns-|source|resolv|up|down)', read('/etc/network/interfaces'), re.I))
    require(not populated('/etc/network/interfaces.d'))
    return digest([hosts, links, cloud, config])


def invocation():
    require(sys.argv[0] == '-c')
    if hasattr(sys, 'orig_argv'):
        return sys.orig_argv[-1]
    return read('/proc/self/cmdline', limit=131072).rstrip('\0').split('\0')[-1]


def previous_guard(source):
    return hashlib.sha256(source.encode('ascii')).hexdigest() in (DEV1, DEV2)


def inspect():
    result = dict(owner='unknown', writable=False, current=[], state='idle', reason='unsupported')
    try:
        trusted('/etc')
        result['reason'] = 'unsafe_file'
        result['partial'] = True
        if os.path.islink(RESOLV):
            target = os.path.normpath(os.path.join('/etc', os.readlink(RESOLV)))
            for directory, owner in (('/run/systemd/resolve', 'systemd-resolved'), ('/run/NetworkManager', 'networkmanager'),
                                     ('/run/resolvconf', 'resolvconf'), ('/usr/lib/systemd', 'systemd-resolved')):
                if target.startswith(directory+'/') and os.path.basename(target) in ('resolv.conf','stub-resolv.conf','resolv.conf.stub'):
                    result.update(owner=owner, reason='managed')
                    if os.path.dirname(target) == directory:
                        data = read(target, limit=1048576, encoding='latin1')
                        result.pop('partial')
                        inventory(data, result)
            return result
        result['reason'] = 'incomplete_inventory'
        data = read(RESOLV, limit=1048576, encoding='latin1')
        result.pop('partial')
        inventory(data, result)
        result['reason'] = 'unsafe_file'
        for marker, owner in (('networkmanager','networkmanager'), ('netplan','netplan'), ('systemd-resolved','systemd-resolved'),
                              ('dhcp','dhcp'), ('dhclient','dhcp'), ('cloud-init','provider'), ('provider','provider'), ('resolvconf','resolvconf')):
            if marker in data.lower():
                result.update(owner=owner, reason='managed')
                return result
        if any(ip in ('127.0.0.53','127.0.0.54') for ip in result['current']):
            result.update(owner='systemd-resolved', reason='managed')
            return result
        if re.search(r'generated|managed|do not|automatically|auto[- ]|created by|written by|dynamic|networkd', data, re.I):
            result['reason'] = 'ownership_uncertain'
            return result
        result['resolver_limit'] = 3
        if result.get('partial'):
            result['reason'] = 'incomplete_inventory'
            return result
        if len(result['current']) > 16:
            result['reason'] = 'too_many_servers'
            return result
        ids = identity(RESOLV)
        require(data == read(RESOLV, 0o644) and ids == identity(RESOLV))
        parsed, timeout, preserve = parse(data)
        require(parsed == result['current'])
        result['timeout_seconds'] = timeout
        if preserve:
            result['reorder_only'] = True
        require(not os.path.ismount(RESOLV) and os.stat('/etc').st_dev == os.stat(RESOLV).st_dev)
        with open('/proc/self/mountinfo') as f:
            require(not any(line.split()[4] == RESOLV for line in f))
        result['reason'] = 'ownership_uncertain'
        management = manager(result)
        if result.get('reorder_only') and len(parsed) < 2:
            raise Refused('invalid_servers')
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
            if exists(GUARD) and sys.argv[0] == '-c':
                installed = read(GUARD, 0o600, 65536)
                require(installed == invocation() or previous_guard(installed))
        require(os.geteuid() == 0 and os.access(RESOLV, os.W_OK) and os.access(RUN, os.X_OK) and hasattr(ctypes.CDLL(None), 'renameat2'))
        require(not os.statvfs('/etc').f_flag & os.ST_RDONLY and os.access('/etc', os.W_OK))
        result.update(writable=True, reason='', management=management,
                      stamp=digest([ids, machine(), os.stat(RESOLV).st_ctime_ns, management]))
    except Refused as e:
        result['reason'] = str(e)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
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
    with open(tmp, 'x', encoding='latin1') as f:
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
    require(read(path, mode, 262144) == data)


def install(source):
    require(source == invocation() and 'pending' not in load())
    if not exists(DIR):
        os.mkdir(DIR, 0o700)
        sync('/etc')
    trusted(DIR, True)
    for path, data, mode in ((GUARD, source, 0o600), (SYSTEM+'/'+UNIT, SERVICE, 0o644)):
        if not exists(path):
            write(path, data, mode)
        elif path == GUARD and read(path, mode, 65536) != source:
            # Keep even a last-moment foreign edit. The restore lock is held;
            # no outstanding guard may depend on the old script at this point.
            previous = read(GUARD, mode, 65536)
            require(previous_guard(previous))
            candidate = DIR+'/.guard-'+os.urandom(12).hex()
            write(candidate, source, mode)
            swap(GUARD, candidate)
            try:
                # Even a different known version is a concurrent change.
                require(read(candidate, mode, 65536) == previous)
            except (OSError, ValueError):
                if read(GUARD, mode, 65536) == source:
                    swap(GUARD, candidate)
                raise
            os.unlink(candidate)
            sync(DIR)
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
    state = json.loads(read(STATE, 0o600, 262144))
    require(state['machine'] == machine() and state['v'] == 1)
    require(state['state'] in ('staged','pending','confirmed','rolled_back') and
            ('pending' in state) == (state['state'] == 'pending'))
    if 'pending' not in state and exists(SLOT):
        if read(SLOT, 0o644) not in (state.get('previous'), state.get('retired')):
            raise Refused('recovery_unavailable')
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
    p = state.get('pending')
    if (p or state).get('reorder'):
        r['reorder'] = True
    if p:
        if 'management' in p and p['management'] != r.get('management') and not r['reason']:
            r['reason'] = 'ownership_uncertain'
        until = p['until'] if p['boot'] == boot() else 0
        remaining = max(0, int(until-now()))
        proposed, timeout, _ = parse(p['after'])
        r.update(writable=False, remaining_seconds=remaining, until_ns=int(until * 1_000_000_000),
                 proposed=proposed, timeout_seconds=timeout)
    try:
        if p:
            require(identity(RESOLV) == p['new'] and identity(SLOT) == p['old'])
        else:
            require(state['current'] == identity(RESOLV))
    except (OSError, ValueError):
        r.update(state='conflict', changed=True, writable=False, reason='external_change')
    return r


def reorder_file(before, order):
    # Move the original literals, not their normalized spellings. Positions,
    # comments, CRLF and even a missing final newline belong to the file.
    pattern = re.compile(r'^(nameserver[ \t]+)([a-fA-F0-9:.]+)', re.M)
    tokens = {address(ip): ip for _, ip in pattern.findall(before)}
    it = iter(order)
    return pattern.sub(lambda m: m[1]+tokens[next(it)], before)


def plan(req, state):
    r = snapshot(state)
    if not r['writable']:
        raise Refused(r['reason'] or 'busy')
    before = read(RESOLV, 0o644)
    current = r['current']
    reorder, restore = req.get('reorder', False), req.get('restore', '')
    if not isinstance(reorder, bool) or not isinstance(restore, str):
        raise Refused('invalid_servers')
    if restore:
        if reorder or req.get('servers') or restore not in ('original','previous') or restore not in state:
            raise Refused('invalid_servers')
        after = state[restore]
        order = parse(after)[0]
        reorder = bool(state.get('reorder') and set(current) == set(order) and
                       order != current and after == reorder_file(before, order))
    else:
        order = req.get('servers')
        if (not isinstance(order, list) or not 2 <= len(order) <= 16 or
                any(address(ip) != ip for ip in order) or len(set(order)) != len(order) or
                (set(current) == set(order)) != reorder or order == current):
            raise Refused('invalid_servers')
        if reorder:
            after = reorder_file(before, order)
        else:
            after = ''.join('nameserver ' + ip + '\n' for ip in order) + OPTIONS + '\n'
    if r.get('reorder_only') and not reorder:
        raise Refused('unsafe_file')
    proposed, timeout, _ = parse(after)
    require(after != before and proposed == order)
    r.update(proposed=proposed, reorder=reorder, timeout_seconds=timeout,
             stamp=digest([r['stamp'],state,after,restore,reorder]))
    return r, after


def swap(first=RESOLV, second=SLOT):
    # RENAME_EXCHANGE keeps the displaced inode, including a late foreign edit.
    require(ctypes.CDLL(None).renameat2(-100, first.encode(), -100, second.encode(), 2) == 0)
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
        require(identity(SLOT) == p['old'] and identity(RESOLV) == p['new'])
        require(p['boot'] == boot() and now() < p['until'])
        state.update(previous=p['before'], current=p['new'], state='confirmed', reorder=p.get('reorder', False))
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
                 job=job, vote=req['vote'], boot=boot(), until=now()+WINDOW,
                 management=r['management'], reorder=r['reorder']))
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
    if plan(req, load())[0]['stamp'] != req['stamp']:
        raise Refused('stale_preview')
    require(re.fullmatch('[a-f0-9]{64}', req['vote']))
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
        if action != 'rollback':
            r = snapshot(state)
            if r['state'] == 'conflict':
                return r
            if r['reason'] or state['pending']['boot'] != boot() or now() >= state['pending']['until']:
                finish(state, False)
                back = snapshot(state)
                back['reason'] = r['reason'] or 'verification_failed'
                return back
            if action == 'vote':
                return r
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
            if isinstance(e, Refused):
                reason = str(e)
            result.pop('stamp', None)
            result.update(state='error', writable=False, reason=reason)
        result.pop('management', None)
        print(json.dumps(result))
