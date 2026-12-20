
import hashlib, ipaddress, os, re, shutil, sys
from pathlib import Path

port, directory, candidate = sys.argv[1:]


def nft(*args):
    return json.loads(f2b_run('nft', '-j', 'list', *args).stdout)['nftables']

def nft_state():
    if not shutil.which('nft'):
        return 'unavailable'
    if not any(t.get('table', {}).get('name') == 'f2b-table' and t['table']['family'] == 'inet' for t in nft('tables')):
        return 'pending'
    items = nft('table', 'inet', 'f2b-table')
    sets = {'addr-set-sshd': 'ip', 'addr6-set-sshd': 'ip6'}
    present, rules, addresses = set(), set(), set()
    hooked = drift = bypass = False
    for item in items:
        chain = item.get('chain', {})
        if chain.get('name') == 'f2b-chain':
            hooked = chain.get('hook') == 'input' and chain.get('type') == 'filter'
        s = item.get('set', {})
        if s.get('name') in sets:
            present.add(s['name'])
            addresses.update(str(ipaddress.ip_address(a)) for a in s.get('elem', []))
        if 'rule' not in item:
            continue
        rule = item['rule']
        expr = rule['expr']
        matches = [e['match'] for e in expr if 'match' in e]
        names = [m['right'][1:] for m in matches if isinstance(m.get('right'), str) and m['right'].startswith('@') and m['right'][1:] in sets]
        if not names:
            # До каждого правила sshd допускаем лишь проверку, учёт и блокировку.
            if rule['chain'] == 'f2b-chain' and any(not e.keys() <= {'match', 'counter', 'drop', 'reject'} for e in expr):
                bypass = True
            continue
        name = names[0]
        if (bypass or rule['chain'] != 'f2b-chain' or len(matches) != 2 or len(expr) != 3 or
                not ('reject' in expr[-1] or 'drop' in expr[-1])):
            return 'unknown'
        for m in matches:
            if m['op'] not in ('==', 'in'):
                return 'unknown'
            payload = m['left']['payload']
            if payload == {'protocol': sets[name], 'field': 'saddr'} and m['right'] == '@'+name:
                continue
            if payload != {'protocol':'tcp', 'field':'dport'} or name in rules:
                return 'unknown'
            value = m['right']
            ports = value['set'] if isinstance(value, dict) else [value]
            if set(ports) != {22 if p.strip() == 'ssh' else int(p) for p in raw_port.split(',')}:
                drift = True
            rules.add(name)
    if not present and not rules:
        return 'unknown' if bypass else 'pending'
    if not hooked or not rules or rules != present:
        return 'unknown'
    data['members'] = sorted(addresses)
    try:
        data['target'] = nft_target(items)
    except KeyError:
        pass
    return 'drift' if drift else 'verified'

native = [a for a in actions if a in ('nftables', 'nftables-multiport') and tcp.get(a)]
if len(actions) > 1:
    native = [a for a in native if port in ['22' if p.strip() == 'ssh' else p.strip() for p in ports[a].split(',')]]
if len(native) > 1:
    data['nft'] = 'unknown'
elif native:
    raw_port = ports[native[0]]
    try:
        data['nft'] = nft_state()
        if data['nft'] == 'pending' and not (
                re.search(r'Currently banned:\s*0\s*$', jail.stdout, re.M) and
                action_property(native[0], 'actionstart_on_demand').lower() in ('true','yes','1')):
            data['nft'] = 'unknown'
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        data['nft'] = 'unknown'

def unit_state(unit, properties):
    result = f2b_run('systemctl', 'show', '-p', 'Id,LoadState,ActiveState,'+properties, unit)
    if result.returncode:
        return {}
    state = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition('=')
        if not sep or (key in state and key != 'Listen'):
            return {}
        # systemctl печатает отдельное Listen= для каждого адреса.
        state[key] = (state.get(key, '') + ' ' + value).strip()
    if state.get('LoadState') != 'loaded' or state.get('ActiveState') != 'active':
        return {}
    return state


def activated(shared):
    sockets = ('ssh.socket', 'sshd.socket')
    services = ('ssh.service', 'sshd.service')
    if not any(os.path.exists(path) and os.path.samefile('/proc/1/exe', path)
               for path in ('/usr/lib/systemd/systemd', '/lib/systemd/systemd')):
        return False
    for name in sockets:
        unit = unit_state(name, 'Listen,Triggers')
        if unit:
            break
    service = unit.get('Triggers')
    if unit.get('Id') not in sockets or service not in services:
        return False
    daemon = unit_state(service, 'MainPID')
    pid = daemon.get('MainPID', '')
    if (daemon.get('Id') not in services or not re.fullmatch('[1-9][0-9]*', pid) or pid == '1' or
            not os.path.samefile('/proc/'+pid+'/exe', '/usr/sbin/sshd')):
        return False
    streams = re.findall(r'(?:^|\s)(\S+)\s+\(Stream\)(?=\s|$)', unit.get('Listen', ''))
    expected = sorted(a for a in streams if a.rsplit(':', 1)[-1] in (port, '22'))
    if expected != sorted(addr for addr, _, _ in shared):
        return False
    for _, owners, inode in shared:
        if owners['sshd'][0] != pid or owners['systemd'][0] != '1':
            return False
        for process, fd in owners.values():
            if os.readlink('/proc/'+process+'/fd/'+fd) != 'socket:['+inode+']':
                return False
    return True


def listener():
    result = f2b_run('ss', '-H', '-ltnpe', '-O')
    if result.returncode:
        return False
    ports, shared = set(), []
    for line in result.stdout.splitlines():
        fields = line.split(None, 5)
        if len(fields) < 5 or fields[0] != 'LISTEN':
            return False
        addr = fields[3]
        p = addr.rsplit(':', 1)[-1]
        if p not in (port, '22'):
            continue
        if len(fields) != 6:
            return False
        owner = fields[5].split()[0]
        pattern = r'\("(sshd|systemd)",pid=([1-9][0-9]*),fd=([0-9]+)\)'
        if not re.fullmatch('users:\\('+pattern+'(?:,'+pattern+r')*\)', owner):
            return False
        processes = re.findall(pattern, owner)
        owners = {name: (pid, fd) for name, pid, fd in processes}
        if 'systemd' in owners:
            inode = re.search(r'\bino:([1-9][0-9]*)\b', fields[5])
            if len(processes) != 2 or 'sshd' not in owners or not inode:
                data['socket_unverified'] = True
                return False
            if addr == '*:'+p and 'v6only:0' in fields[5].split():
                addr = '[::]:'+p
            shared.append((addr, owners, inode[1]))
        ports.add(p)
    if shared:
        data['socket_unverified'] = True
        try:
            if not activated(shared):
                return False
        except OSError:
            return False
        data['socket_unverified'] = False
        data['socket_ids'] = sorted(addr+' '+owners['sshd'][0]+' '+inode for addr, owners, inode in shared)
    data['fallback'] = '22' in ports and port != '22'
    return port in ports


legacy = """[DEFAULT]
maxretry = 5
findtime = 10m
bantime  = 5m
bantime.increment = true
bantime.factor = 12
bantime.maxtime = -1
backend = systemd

[sshd]
enabled = true
port    = 22
mode    = aggressive
"""
xkit = """[sshd]
enabled = true
port = 22
backend = systemd
mode = aggressive
maxretry = 5
findtime = 10m
bantime = 5m
bantime.increment = true
bantime.factor = 12
"""


def policy():
    base = Path(directory)
    jails = base / 'jail.d'
    if any(d.is_symlink() or not d.is_dir() for d in (base, jails, base/'action.d', base/'filter.d')):
        return None
    # Имена пакетных файлов сами по себе не подтверждают политику Debian.
    package = {}
    for line in f2b_run('dpkg-query', '-W', '-f=${Conffiles}', 'fail2ban').stdout.splitlines():
        fields = line.split()
        if len(fields) == 2:
            package[Path(fields[0])] = fields[1]
    files = {}
    required = {base/'jail.conf', base/'action.d/nftables.conf', base/'filter.d/sshd.conf'}
    for pattern in ('paths-*.conf', 'jail.d/*.conf', 'filter.d/common.conf', 'action.d/nftables*.conf'):
        required.update(base.glob(pattern))
        required.update(path for path in package if path.match(str(base / pattern)))
    for path in required:
        if path.is_symlink() or not path.is_file() or path not in package:
            return None
        body = path.read_bytes()
        if hashlib.md5(body, usedforsecurity=False).hexdigest() != package[path]:
            return None
        if path == base/'jail.conf' or path.parent == jails:
            files[path.name] = body.decode()
    for path in [*base.glob('*.local'), *jails.glob('*.local'), *base.glob('action.d/*.local'), *base.glob('filter.d/*.local')]:
        if path.is_symlink() or not path.is_file():
            return None
        if candidate and path == jails/'zz-xkit-sshd-ports.local' and path.read_bytes() == candidate.encode():
            continue
        template = {base/'jail.local': legacy, jails/'xkit-sshd.local': xkit}.get(path)
        if not template or path.read_bytes() != template.encode():
            return None
        files[path.name] = template
    if not files.keys() & {'jail.local', 'xkit-sshd.local', 'defaults-debian.conf'}:
        return None
    return files


if directory and data.get('nft') in ('verified', 'pending', 'drift') and data['service_active'] and data['enabled']:
    data['listener'] = listener()
    if (data['listener'] and len(actions) == 1 and port != '22' and (candidate or raw_port in ('22', 'ssh')) and
            re.search(r'Currently banned:\s*[0-9]+\s*$', jail.stdout, re.M) and
            action_property(actions[0], 'protocol').lower() == 'tcp'):
        try:
            data['policy'] = policy()
        except (OSError, ValueError):
            pass
print(json.dumps(data))