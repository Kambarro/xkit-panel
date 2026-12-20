
import hashlib, ipaddress, re, shutil, sys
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

def listener():
    result = f2b_run('ss', '-H', '-ltnp')
    if result.returncode:
        return False
    ports = set()
    for line in result.stdout.splitlines():
        fields = line.split(None, 5)
        if len(fields) < 5 or fields[0] != 'LISTEN':
            return False
        p = fields[3].rsplit(':', 1)[-1]
        if p not in (port, '22'):
            continue
        if len(fields) != 6 or set(re.findall(r'\("([^"]+)",pid=', fields[5])) != {'sshd'}:
            return False
        ports.add(p)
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