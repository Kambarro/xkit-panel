
import ipaddress, re, sys


def nft(*args):
    return json.loads(f2b_run('nft', '-j', 'list', *args).stdout)['nftables']


# Не возвращаем сам журнал: в нём могут быть чужие адреса и текст команд.
def recent_events():
    target = f2b_run(client, 'get', 'logtarget').stdout.strip().split()
    file_log = target and target[-1] == '/var/log/fail2ban.log'
    if file_log:
        import stat
        fd = os.open('/var/log/fail2ban.log', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as log:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return
            log.seek(max(0, info.st_size - 65536))
            lines = log.read(65536).decode(errors='replace').splitlines()
    else:
        log = f2b_run('journalctl', '-b', '-u', 'fail2ban.service', '--since=-5min', '-n', '100', '--no-pager', '-o', 'cat')
        lines = log.stdout.splitlines()
    for line in reversed(lines):
        dated = re.match(r'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d{3} (.*)', line)
        if dated:
            try:
                stamp = time.mktime(time.strptime(dated[1], '%Y-%m-%d %H:%M:%S'))
            except (ValueError, OverflowError):
                continue
            if 0 <= time.time()-stamp <= 300:
                yield dated[2]
        elif not file_log:
            yield line


def failed_ban(action, missing):
    for line in recent_events():
        event = re.match(r'fail2ban\.actions\s+\[\d+\]:\s+(.*)', line)
        if not event:
            continue
        notice = re.fullmatch(r'NOTICE\s+\[sshd\] (?:Restore )?(?:Ban|Unban) (\S+)', event[1])
        if notice:
            missing.discard(str(ipaddress.ip_address(notice[1])))
        failure = re.match(r"ERROR\s+Failed to execute ban jail 'sshd' action '([^']+)' info 'ActionInfo\(\{'ip': '([^']+)'", event[1])
        if failure and failure[1] == action and str(ipaddress.ip_address(failure[2])) in missing:
            return True
    return False


def blocks(verdict):
    if verdict == {'drop': None} or verdict == {'reject': None}:
        return True
    return verdict.keys() == {'reject'} and isinstance(verdict['reject'], dict)


def nft_state(members):
    tables = nft('tables')
    if not isinstance(tables, list) or any(not ('metainfo' in t or 'table' in t) for t in tables):
        return 'unknown'
    if not any(t['table']['name'] == 'f2b-table' and t['table']['family'] == 'inet' for t in tables if 'table' in t):
        return 'absent'
    items = nft('table', 'inet', 'f2b-table')
    if not isinstance(items, list):
        return 'unknown'
    sets = {'addr-set-sshd': 4, 'addr6-set-sshd': 6}
    present, rules = set(), set()
    hooked = drift = bypass = False
    expected = {22 if p.strip() == 'ssh' else int(p) for p in raw_port.split(',')}
    for item in items:
        if 'table' in item:
            table = item['table']
            if table['name'] != 'f2b-table' or table['family'] != 'inet' or 'dormant' in table.get('flags', []):
                return 'unknown'
        chain = item.get('chain', {})
        if chain.get('name') == 'f2b-chain':
            if (hooked or chain['family'] != 'inet' or chain['table'] != 'f2b-table' or
                    chain.get('hook') != 'input' or chain.get('type') != 'filter'):
                return 'unknown'
            hooked = True
        s = item.get('set', {})
        if s.get('name') in sets:
            version = sets[s['name']]
            if (s['family'] != 'inet' or s['table'] != 'f2b-table' or s['name'] in present or
                    s['type'] != 'ipv%d_addr' % version):
                return 'unknown'
            if not isinstance(s.get('elem', []), list):
                return 'unknown'
            present.add(s['name'])
            members[version] = {str(ipaddress.ip_address(a)) for a in s.get('elem', [])}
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
        if (bypass or rule['family'] != 'inet' or rule['table'] != 'f2b-table' or rule['chain'] != 'f2b-chain' or
                name in rules or len(names) != 1 or len(expr) != 3 or any(e.keys() != {'match'} for e in expr[:2]) or
                not blocks(expr[-1])):
            return 'unknown'
        proto = 'ip' if sets[name] == 4 else 'ip6'
        for m in matches:
            if m['op'] not in ('==', 'in'):
                return 'unknown'
            if m['left'] == {'payload': {'protocol': proto, 'field': 'saddr'}} and m['right'] == '@'+name:
                continue
            if m['left'] != {'payload': {'protocol': 'tcp', 'field': 'dport'}}:
                return 'unknown'
            value = m['right']
            ports = value['set'] if isinstance(value, dict) else [value]
            if not isinstance(ports, list) or not ports or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
                return 'unknown'
            drift |= set(ports) != expected
            rules.add(name)
    if not present and not rules:
        return 'unknown' if bypass else 'absent'
    if not rules and not any('rule' in item for item in items):
        return 'orphan'
    if not hooked or not rules or rules != present:
        return 'unknown'
    if len(sys.argv) > 2 and sys.argv[2]:
        try:
            data['target'] = nft_target(items)
        except KeyError:
            pass
    return 'drift' if drift else 'verified'


def reconcile(state, action, members):
    if state == 'unknown':
        return state
    count = re.findall(r'^[ \t|`-]*Currently banned:[ \t]*([0-9]+)[ \t]*$', jail.stdout, re.M)
    rows = re.findall(r'^[ \t|`-]*Banned IP list:[ \t]*(.*)$', jail.stdout, re.M)
    if len(count) != 1 or len(rows) > 1:
        return 'bans'
    if state == 'orphan':
        if not int(count[0]):
            return 'unknown'
        # Без правила даже оставшиеся в наборе адреса не блокируются.
        state = 'absent'
        members = {4: set(), 6: set()}
    if state == 'absent' and int(count[0]) > 0 and not rows:
        return 'absent'
    try:
        addresses = [ipaddress.ip_address(a) for a in rows[0].split()] if rows else []
    except ValueError:
        return 'bans'
    if int(count[0]) != len(addresses) or len(addresses) != len(set(addresses)):
        return 'bans'
    if state == 'absent' and not addresses:
        # Fail2ban 1.1.0 определяет флаг по семействам даже без явной опции.
        demand = (action_property(action, '_startOnDemand') or
                  action_property(action, 'actionstart_on_demand')).lower()
        return 'pending' if demand in ('true','yes','1') else 'unknown'
    missing = set()
    mismatch = []
    for version in (4, 6):
        active = {str(a) for a in addresses if a.version == version}
        if active != members[version]:
            mismatch.append('IPv%d' % version)
            missing.update(active - members[version])
    if missing:
        try:
            if failed_ban(action, missing):
                return 'failed'
        except (OSError, ValueError):
            pass
    if state == 'drift' and len(sys.argv) > 2 and not sys.argv[2]:
        return state  # Несовпадение банов не должно скрывать неверный порт.
    if mismatch and state != 'absent':
        data['ban_family'] = ', '.join(mismatch)
        return 'bans'
    # Ремонт сверяет объединённый список только после проверки обеих семей.
    data['members'] = sorted(members[4] | members[6])
    return state


native = [a for a in actions if a in ('nftables', 'nftables-multiport') and tcp.get(a)]
if len(native) == 1:
    data['nft_action'] = native[0]
if not shutil.which('nft') and any(a == 'nftables' or a.startswith('nftables-') for a in actions):
    data['nft'] = 'missing'
elif len(native) > 1:
    data['nft'] = 'unknown'
elif native:
    raw_port = ports[native[0]]
    try:
        members = {4: set(), 6: set()}
        data['nft'] = reconcile(nft_state(members), native[0], members)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        data['nft'] = 'unknown'
