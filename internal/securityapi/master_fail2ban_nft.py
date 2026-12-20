
# Только ранее проверенные правила sshd; их адресные наборы остаются на месте.
import copy, json, subprocess, sys


def nft_target(items):
    sets = {'addr-set-sshd', 'addr6-set-sshd'}
    target = {'sets': {}, 'rules': []}
    for item in items:
        if item.get('table', {}).get('name') == 'f2b-table':
            target['table'] = item['table']['handle']
        if item.get('chain', {}).get('name') == 'f2b-chain':
            target['chain'] = item['chain']['handle']
        addr = item.get('set', {})
        if addr.get('name') in sets:
            target['sets'][addr['name']] = addr['handle']
        rule = item.get('rule', {})
        if any(m.get('match', {}).get('right') in ('@addr-set-sshd', '@addr6-set-sshd') for m in rule.get('expr', [])):
            target['rules'].append(rule)
    return target


def replace_ports():
    before = json.load(sys.stdin)
    ports, undo = sys.argv[1:]
    desired = sorted(map(int, ports.split(',')))
    after = copy.deepcopy(before)
    for rule in after['rules']:
        if (rule.keys() != {'family', 'table', 'chain', 'handle', 'expr'} or rule['family'] != 'inet' or
                rule['table'] != 'f2b-table' or rule['chain'] != 'f2b-chain' or not isinstance(rule['handle'], int)):
            sys.exit(1)
        # Не исполняем произвольные выражения, даже если они ссылаются на тот же set.
        port, src, verdict = rule['expr']
        if port != {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 22}}:
            sys.exit(1)
        if not any(src == {'match': {'op': '==', 'left': {'payload': {'protocol': proto, 'field': 'saddr'}}, 'right': name}}
                   for proto, name in [('ip', '@addr-set-sshd'), ('ip6', '@addr6-set-sshd')]):
            sys.exit(1)
        if verdict not in ({'reject': {'type': 'icmp', 'expr': 'port-unreachable'}},
                           {'reject': {'type': 'icmpv6', 'expr': 'port-unreachable'}},
                           {'reject': {'type': 'icmpx', 'expr': 'port-unreachable'}}, {'drop': None}):
            sys.exit(1)
        port['match']['right'] = desired[0] if len(desired) == 1 else {'set': desired}
    items = json.loads(subprocess.check_output(['nft', '-j', 'list', 'table', 'inet', 'f2b-table'], timeout=2))['nftables']
    current = nft_target(items)
    if undo == 'true':
        if current == before:
            return
        before, after = after, before
    if current != before or not before['rules']:
        sys.exit(1)
    commands = [{'replace': {'rule': r}} for r in after['rules']]
    subprocess.run(['nft', '-j', '-f', '-'], input=json.dumps({'nftables': commands}).encode(), timeout=2, check=True)
