
# Read-only inventory and a single, bounded vote for the confirmed switch.
import ipaddress
os.environ['LC_ALL'] = 'C'
action, proto, sni, domain, backend = sys.argv[1:]
TLS_PORT = int(backend)
require = fw['require']
sha = lambda data: hashlib.sha256(data).hexdigest()
peer, _, local, ssh_port = os.environ['SSH_CONNECTION'].split()
peer, local = str(ipaddress.ip_address(peer)), str(ipaddress.ip_address(local))


def listeners(protocol):
    for suffix in ('', '6'):
        table = Path('/proc/net/' + protocol + suffix)
        if suffix and not table.exists():
            continue
        for row in table.read_text().splitlines()[1:]:
            fields = row.split()
            if protocol == 'udp' or fields[3] == '0A':
                yield int(fields[1].split(':')[1], 16), 'socket:[' + fields[9] + ']'


def firewall():
    if not shutil.which('ufw'):
        require(not Path('/etc/ufw').exists())
        return None
    if fw['run']('ufw', 'status', 'verbose').strip() == 'Status: inactive':
        return None
    files = fw['rule_files']()
    state, verbose, numbered = fw['snapshot']()
    policy, = [l for l in state[0] if l.startswith('Default:')]
    require(re.fullmatch(r'Default: (deny|reject) \(incoming\), allow \(outgoing\)(, (disabled|deny|reject|allow) \(routed\))?', policy))
    require(files == fw['rule_files']())
    return files, state, verbose, numbered


def inventory():
    original = xray_snapshot(XRAY_CONFIG)
    cfg = json.loads(original[-1], object_pairs_hook=fw['helpers']['unique'])
    ib, = cfg['inbounds']
    require(ib['tag'] == 'vless-tunnel' and ib['listen'] == '0.0.0.0')
    current = 'udp' if ib['protocol'] == 'hysteria' else 'tcp'
    owned = process_sockets(XRAY_PROC / xray_unit())
    require(any(port == ib['port'] and inode in owned for port, inode in listeners(current)))
    occupied = sorted({port for port, inode in listeners(proto)
                       if not (proto == current and port == ib['port'] and inode in owned)})
    page = ''
    if domain != '-':
        page = main(domain, 'check', 'local-tls' if TLS_PORT == 8443 else None)
        exclusive()
        audit(config(domain, True))
        nginx_owner(True, TLS_PORT == 8443)
    tls = False
    if re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9.-]+', sni):
        live = LE / 'live' / sni
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(live/'fullchain.pem', live/'privkey.pem')
            run('openssl', 'x509', '-in', str(live/'fullchain.pem'), '-noout', '-checkend', '0')
            tls = 'does match certificate' in run('openssl','x509','-in',str(live/'fullchain.pem'),'-noout','-checkhost',sni)
        except (OSError, CamoError):
            pass
    rules = firewall()
    before = sha(original[-1])
    digest = sha(json.dumps([peer, local, ssh_port, before, page, rules, tls], sort_keys=True).encode())
    return original, rules, dict(connection=os.environ['SSH_CONNECTION'], digest=digest, config=before,
                                 inbound=sha(json.dumps(ib, sort_keys=True, separators=(',', ':')).encode()),
                                 page=page, busy=occupied, tls=tls, rules=rules[2] if rules else '')


# Compare and mutate inside the native lock. Never issue an unqualified delete
# or replay an old ruleset over an administrator's later changes.
def locked_action(expected, args, lease):
    import gettext
    from ufw.frontend import UFWFrontend, parse_command
    from ufw.util import create_lock, release_lock
    sys.argv[0] = '/usr/sbin/ufw'
    gettext.install('ufw')
    files, state, verbose, numbered = expected
    lock = create_lock(lockfile='/run/ufw.lock', dryrun=False)
    require(lock is not None)
    try:
        ui = UFWFrontend(False)
        for key, text in [('status-verbose', verbose), ('status-numbered', numbered)]:
            require(ui.do_action(key, '', '', False)+'\n' == text)
        require(files == fw['rule_files']())
        if isinstance(args, int):
            action_args = ('delete-'+str(args), '', '', True)
        else:
            pr = parse_command(['/usr/sbin/ufw', *args])
            family = 'v6' if ':' in local else 'v4'
            require(pr.action == 'allow' and not pr.force and not pr.dryrun and pr.data['iptype'] == family)
            action_args = ('allow', pr.data['rule'], family, False)
        try:
            ui.do_action(*action_args)
        finally:
            # Never compensate a change made before our write or after unlock.
            lease[0] = fw['rule_files']()
    finally:
        release_lock(lock)
    now = firewall()
    require(now and now[0] == lease[0])
    return now


def grant(port, protocol, tag):
    return ['allow','proto',protocol,'from',peer,'to',local,'port',str(port),'comment',tag]


def scoped_access(before, port, tag, undo, lease):
    body = f'{local} {port}/{proto} ALLOW IN {peer}'
    rule = body, tag
    require(before and all(row[0] != body and row[1] != tag for row in before[1][1]))
    def revert():
        now = firewall()
        if now and now[1] == before[1]:
            return
        require(now and now[0] == lease[0])
        i = verify(now)
        require(locked_action(now, i+1, lease)[1] == before[1])
    def verify(now):
        meta, rows = now[1]
        i = rows.index(rule)
        require((meta, rows[:i]+rows[i+1:]) == before[1])
        return i
    undo.callback(revert)
    inserted = locked_action(before, grant(port, proto, tag), lease)
    verify(inserted)
    return inserted


def retire_access(before, previous, port, undo, lease):
    old = previous['port']
    protocol = 'udp' if previous['protocol'] == 'hysteria' else 'tcp'
    if (not before or old in (22, 80, int(ssh_port)) or (old, protocol) == (443, 'tcp')
            or (old, protocol) == (port, proto) or any(p == old for p, _ in listeners(protocol))):
        return before
    body = f'{local} {old}/{protocol} ALLOW IN {peer}'
    meta, rows = before[1]
    matches = [(i, tag) for i, (text, tag) in enumerate(rows) if text == body]
    if len(matches) != 1:
        return before
    i, tag = matches[0]
    match = re.fullmatch(r'XKIT:transport-([A-Z2-7]{26,64})', tag)
    if not match or sum(comment == tag for _, comment in rows) != 1:
        return before
    # A comment alone can be supplied by an administrator. The private
    # receipt must also attest this precise grant was created by our worker.
    pending, done = reality_paths(match[1])
    receipt = done / 'grant'
    if trusted(pending, True) or not trusted(receipt) or receipt.read_text() != body:
        return before
    after = meta, rows[:i]+rows[i+1:]
    def revert():
        now = firewall()
        if now and now[1] == before[1]:
            return
        require(now and now[0] == lease[0] and now[1] == after)
        args = grant(old, protocol, tag)
        if i < len(after[1]):
            args = ['insert', str(i+1), *args]
        require(locked_action(now, args, lease)[1] == before[1])
    undo.callback(revert)
    removed = locked_action(before, i+1, lease)
    require(removed[1] == after)
    return removed


def wait_for(test):
    for _ in range(50):
        if test():
            return
        time.sleep(.1)
    raise CamoError('listener not ready')


def share(domain, page, undo):
    global TLS_PORT
    old = config(domain, True)
    require(trusted(CONF) and CONF.read_text() == old and TLS_PORT == 443)
    dual = old.replace('listen 443 ssl;', 'listen 443 ssl;\n    listen 127.0.0.1:8443 ssl;')
    TLS_PORT = 8443
    new = config(domain, True)
    def revert():
        global TLS_PORT
        TLS_PORT = 443
        require(trusted(CONF) and CONF.read_text() in (old, dual, new))
        restore(old, True)
        wait_for(lambda: 443 in nginx_owner(True)[1])
        require(check(domain) == page)
    undo.callback(revert)
    activate(dual, True)
    wait_for(lambda: any(p == 8443 for p, _ in listeners('tcp')))
    require(verify(domain, SITE/'index.html') == page and CONF.read_text() == dual)
    activate(new, True)
    wait_for(lambda: not any(p == 443 for p, _ in listeners('tcp')))
    require(check(domain) == page)


def receive():
    require(select.select([sys.stdin], [], [], min(90, remaining()))[0])
    line = sys.stdin.buffer.readline(2 << 20)
    require(line.endswith(b'\n'))
    return json.loads(line)


generation = XRAY_CONFIG.parent / '.xkit-transport-generation'


def record_generation(op, original, new):
    # Bind even a negative decision to this worker and the displaced inode.
    trusted(generation)
    atomic(generation, json.dumps([op, original[:-1], sha(original[-1]), sha(new)]), 0o600)
    with generation.open('rb') as f:
        os.fsync(f.fileno())
    fd = os.open(generation.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def switch():
    global deadline, cancelled
    for sig in STOP_SIGNALS:
        signal.signal(sig, cancel)
    request = receive()
    op = request['op']
    with ExitStack() as locks, ExitStack() as undo:
        lock_migration(locks)
        pending, done = reality_paths(op)
        require(not trusted(pending, True) and not trusted(done, True))
        if domain != '-':
            lock_directory(locks, SITE.parent)
        original, rules, info = inventory()
        require(info['digest'] == request['digest'])
        old = json.loads(original[-1])
        require(old['inbounds'] == [request['old']])
        ib = request['inbound']
        port = ib['port']
        shared = request['share']
        if shared:
            require(domain != '-' and TLS_PORT == 443 and proto == 'tcp' and port == 443 and 8443 not in info['busy'])
            require(ib['streamSettings']['realitySettings']['dest'] == '127.0.0.1:8443')
        else:
            require(port not in info['busy'])
        old['inbounds'] = [ib]
        new = json.dumps(old, indent=2, ensure_ascii=False).encode()
        try:
            record_generation(op, original, new)
            lease = [None]
            if request['add']:
                require(not shared and port != int(ssh_port))
                rules = scoped_access(rules, port, 'XKIT:transport-'+op, undo, lease)
            if shared:
                share(domain, info['page'], undo)
            commit = prepare_xray(original, new, undo, op)
            if request['add']:
                proof = pending / 'grant'
                undo.callback(proof.unlink, missing_ok=True)
                atomic(proof, f'{local} {port}/{proto} ALLOW IN {peer}', 0o600)
            rules = retire_access(rules, request['old'], port, undo, lease)
            def verify_switch():
                require(xray_snapshot(XRAY_CONFIG)[-1] == new)
                sockets = process_sockets(XRAY_PROC / xray_unit())
                require(any(p == port and inode in sockets for p, inode in listeners(proto)))
                if domain != '-':
                    require(check(domain) == info['page'])
                    nginx_owner(True, TLS_PORT == 8443)
                require(firewall() == rules)
            verify_switch()
            print(json.dumps(dict(config=new.decode(),digest=sha(new),rules=sha((rules[2] if rules else '').encode()))),flush=True)
            require(receive() == op)
            verify_switch()
            require(not cancelled)
            commit()
            undo.pop_all()
        except BaseException:
            for sig in STOP_SIGNALS:
                signal.signal(sig, signal.SIG_IGN)
            signal.alarm(0)
            cancelled = False
            deadline = time.monotonic()+35
            undo.close()
            require(xray_snapshot(XRAY_CONFIG) == original)
            xray_unit()
            if domain != '-':
                require(check(domain) == info['page'])
            print('rolled-back',flush=True)
            raise
        print('committed',flush=True)


def outcome():
    global TLS_PORT
    request = receive()
    pending, done = reality_paths(request['Op'])
    with ExitStack() as locks:
        lock_migration(locks)
        if domain != '-':
            lock_directory(locks, SITE.parent)
        require(not trusted(pending, True))
        committed = trusted(done, True)
        if request['Candidate']:
            require(trusted(generation))
            old = xray_snapshot(done / 'config.json' if committed else XRAY_CONFIG)
            if json.loads(generation.read_text()) != [request['Op'], list(old[:-1]), request['Old'], request['Candidate']]:
                print('{}')
                return
        if committed:
            require(sha(xray_snapshot(done / 'config.json')[-1]) == request['Old'])
            if request['Share']:
                TLS_PORT = 8443
        original, _, info = inventory()
        info['committed'] = committed
        if committed:
            require(info['config'] == request['Candidate'])
            info['actual'] = original[-1].decode()
        else:
            require(info['config'] == request['Old'])
        print(json.dumps(info))


try:
    if action == 'plan':
        print(json.dumps(inventory()[2]))
    elif action == 'outcome':
        outcome()
    elif action == 'apply':
        signal.signal(signal.SIGALRM, input_timeout)
        signal.alarm(145)
        switch()
    else:
        sys.exit(1)
except Exception:
    sys.exit(1)