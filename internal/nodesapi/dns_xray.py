# Loaded after the same trusted path, unit, directory lock and exchange/undo
# helpers used by the transport switch. No HTTP, DB or shell inputs here.
import ipaddress
import struct


def require(ok):
    if not ok:
        raise ValueError


def unique(pairs):
    require(len({k.casefold() for k, _ in pairs}) == len(pairs))
    return dict(pairs)


def endpoint(value):
    require(isinstance(value, str) and len(value) <= 80 and '%' not in value)
    proto, sep, host = value.partition('://')
    if not sep:
        proto, host = 'udp', value
    else:
        require(proto in ('tcp', 'https'))
        if proto == 'https':
            require(host.endswith('/dns-query'))
            host = host[:-len('/dns-query')]
        if ':' in host:
            require(host.startswith('[') and host.endswith(']'))
            host = host[1:-1]
    ip = ipaddress.ip_address(host)
    require(str(ip) == host and ip.is_global and not ip.is_multicast and not ip.is_reserved
            and (ip.version == 4 or ip.ipv4_mapped is None))
    return proto, ip


def dns_candidate(raw, servers):
    cfg = json.loads(raw, object_pairs_hook=unique)
    require('servers' not in cfg)
    dns = cfg['dns']
    old = dns['servers']
    require(dns == {'queryStrategy': 'UseIPv4', 'servers': old})
    for items in (old, servers):
        require(type(items) is list and 1 <= len(items) <= 3)
        for item in items:
            endpoint(item)
        require(len(set(items)) == len(items))
    # Do not reserialize routing, credentials, numeric fields or even whitespace.
    matches = list(re.finditer(rb'"servers"\s*:\s*\[(\s*)"[^"\\]*"(?:\s*,\s*"[^"\\]*")*(\s*)\]', raw))
    require(len(matches) == 1)
    m = matches[0]
    sep = b',' + m[1]
    buf = sep.join(json.dumps(x).encode() for x in servers)
    new = raw[:m.end(1)] + buf + raw[m.start(2):]
    dns['servers'] = servers
    require(json.loads(new, object_pairs_hook=unique) == cfg)
    return old, new


def dns_answer(query, reply):
    # Only a direct A answer for this exact question is evidence. CNAME-only,
    # truncated or malformed answers are inconclusive, never positive.
    require(len(query) < len(reply) <= 4096 and query[:2] == reply[:2])
    flags, questions, answers = struct.unpack('!HHH', reply[2:8])
    require(flags & 0xfa0f == 0x8000 and questions == 1 and answers > 0)
    require(reply[12:len(query)] == query[12:])
    pos = len(query)
    name = query[12:-4]
    for _ in range(answers):
        if reply[pos:pos+2] == b'\xc0\x0c':
            pos += 2
        else:
            require(reply.startswith(name, pos))
            pos += len(name)
        require(reply[pos:pos+4] == b'\0\1\0\1' and reply[pos+8:pos+10] == b'\0\4')
        data = reply[pos+10:pos+14]
        require(len(data) == 4 and ipaddress.ip_address(data).is_global and not ipaddress.ip_address(data).is_multicast)
        pos += 14


def probe_dns(servers):
    for value in servers:
        proto, ip = endpoint(value)
        q = os.urandom(2) + b'\x01\0\0\1' + bytes(6) + b'\7example\3com\0\0\1\0\1'
        signal.setitimer(signal.ITIMER_REAL, min(4, remaining()))
        try:
            if proto == 'https':
                # No bootstrap resolver, redirects or user-controlled paths.
                conn = http.client.HTTPSConnection(str(ip), port=443, timeout=3, context=ssl.create_default_context())
                try:
                    conn.request('POST', '/dns-query', q, {'Content-Type': 'application/dns-message',
                                                          'Accept': 'application/dns-message'})
                    answer = conn.getresponse()
                    require(answer.status == 200 and answer.headers.get_content_type() == 'application/dns-message')
                    reply = answer.read(4097)
                finally:
                    conn.close()
            else:
                family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
                with socket.socket(family, socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM) as s:
                    s.settimeout(3)
                    s.connect((str(ip), 53))
                    if proto == 'udp':
                        s.send(q)
                        reply = s.recv(4097)
                    else:
                        s.sendall(struct.pack('!H', len(q))+q)
                        with s.makefile('rb') as stream:
                            size, = struct.unpack('!H', stream.read(2))
                            require(0 < size <= 4096)
                            reply = stream.read(size)
                            require(len(reply) == size)
            dns_answer(q, reply)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def receive_dns():
    # A peer can disappear even halfway through a line. Bound the whole read.
    signal.setitimer(signal.ITIMER_REAL, min(75, remaining()))
    try:
        line = sys.stdin.buffer.readline(4096)
        require(line.endswith(b'\n'))
        return json.loads(line, object_pairs_hook=unique)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


def dns_pid(master, ib):
    desc = 'Xray-core (XKIT Panel)' if master else 'Xray-core (XKIT Panel node)'
    require(run('systemctl','show','-p','Description','--value','xray.service') == desc)
    pid = xray_unit()
    owned = process_sockets(XRAY_PROC / pid)
    ports = {443, 62789} if master else {ib['port']}
    network = 'udp' if ib['protocol'] == 'hysteria' else 'tcp'
    for suffix in ('', '6'):
        path = XRAY_PROC / 'net' / (network+suffix)
        if suffix and not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            row = line.split()
            if network == 'udp' or row[3] == '0A':
                if 'socket:[' + row[9] + ']' in owned:
                    ports.discard(int(row[1].split(':')[1],16))
    require(not ports)
    return pid


def durable(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def interrupted(journal, original, new):
    # A power loss can outlive even a transient systemd service. Never edit
    # during startup/preview. A new apply must target the exact displaced
    # bytes; owner-confirmed recovery is separate and never votes.
    if not trusted(journal):
        return None
    record = xray_snapshot(journal)
    op, meta, before, candidate, *identity = json.loads(record[-1])
    pending, done = reality_paths(op)
    staged, committed = trusted(pending, True), trusted(done, True)
    require(not (staged and committed))
    if list(original[:-1]) == meta and digest(original[-1]) == before:
        require(not committed)
        if staged:
            other = xray_snapshot(pending/'config.json')
            require(digest(other[-1]) == candidate and (not identity or identity == [list(other[:-1])]))
    else:
        require((staged or committed) and digest(original[-1]) == candidate)
        require(not identity or identity == [list(original[:-1])])
        backup = xray_snapshot((pending if staged else done)/'config.json')
        require(list(backup[:-1]) == meta and digest(backup[-1]) == before)
        require(committed or new == backup[-1])
    return record


def recover_dns(proof, journal, current, servers, master, ib, pid):
    # The journal binds both inodes. An interrupted return may already have
    # exchanged them back; in that case never put B on disk again.
    op, before, candidate = proof
    pending, done = reality_paths(op)
    backup = pending/'config.json'
    intent = xray_snapshot(journal)
    prior, meta, old, new, identity = json.loads(intent[-1])
    require([prior, old, new] == proof and not trusted(done, True))
    other = xray_snapshot(backup)
    swapped = list(current[:-1]) != meta
    a, b = (other, current) if swapped else (current, other)
    require(list(a[:-1]) == meta and list(b[:-1]) == identity)
    require(digest(a[-1]) == before and digest(b[-1]) == candidate)
    require(dns_candidate(a[-1], servers)[1] == b[-1])

    def unchanged():
        return (xray_snapshot(journal) == intent and not trusted(done, True) and
                trusted(pending, True) and list(pending.iterdir()) == [backup])

    def exchange():
        require(not ctypes.CDLL(None).renameat2(-100, os.fsencode(backup), -100, os.fsencode(XRAY_CONFIG), 2))

    run(str(XRAY_BIN), 'run', '-test', '-config', str(backup if swapped else XRAY_CONFIG))
    require(dns_pid(master, ib) == pid and unchanged() and not cancelled)
    require(xray_snapshot(backup) == other and xray_snapshot(XRAY_CONFIG) == current)
    if swapped:
        exchange()
        # A concurrent writer in the last rename window must keep its file.
        try:
            require(xray_snapshot(backup) == b)
        except (CamoError, ValueError):
            if xray_snapshot(XRAY_CONFIG) == a:
                exchange()
            raise
    durable(pending)
    durable(journal.parent)
    require(unchanged() and xray_snapshot(backup) == b and xray_snapshot(XRAY_CONFIG) == a)
    run('systemctl', 'restart', 'xray.service')
    time.sleep(.25)
    live = dns_pid(master, ib)
    displaced, receipt = fingerprint(backup.lstat()), fingerprint(journal.lstat())
    require(live != pid and unchanged() and xray_snapshot(XRAY_CONFIG) == a and xray_snapshot(backup) == b)
    remove_checked(backup, displaced, b[-1])
    pending.rmdir()
    durable(journal.parent)
    require(xray_snapshot(journal) == intent)
    remove_checked(journal, receipt, intent[-1])
    durable(journal.parent)
    return a, live


def dns_outcome(proof, journal, raw, servers):
    # A matching DNS list alone cannot distinguish commit from a staged
    # exchange, or even a change which kept the same list (inheritance).
    op, before, candidate = proof
    pending, done = reality_paths(op)
    require(not trusted(pending, True))
    if trusted(journal):
        prior, _, old, new, *_ = json.loads(xray_snapshot(journal)[-1])
        require([prior, old, new] == proof)
    if trusted(done, True):
        backup = xray_snapshot(done / 'config.json')[-1]
        require(digest(backup) == before and digest(raw) == candidate)
        require(dns_candidate(backup, servers)[1] == raw)
        return 'committed'
    require(digest(raw) == before)
    return 'reverted'


def dns_transaction():
    global deadline, cancelled
    signal.signal(signal.SIGALRM, input_timeout)
    for sig in STOP_SIGNALS:
        signal.signal(sig, cancel)
    req = receive_dns()
    guard, op, servers = req['guard'], req['op'], req['servers']
    master = bool(guard)
    parent = XRAY_CONFIG.parent
    journal = parent / '.xkit-dns-intent'
    with ExitStack() as locks:
        lock_migration(locks)
        reconcile = req.get('recover') is True
        recover = False
        if reconcile:
            require(not op and 'inspect' in req)
            recover = trusted(reality_paths(req['inspect'][0])[0], True)
        if op or (reconcile and (recover or trusted(journal))):
            if master:
                require(trusted(Path(guard)))
                file = locks.enter_context(open(guard, 'rb'))
                fcntl.flock(file, fcntl.LOCK_SH | fcntl.LOCK_NB)
            update = Path(str(XRAY_BIN)+'.update.lock')
            trusted(update)
            fd = os.open(update, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            locks.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        original = xray_snapshot(XRAY_CONFIG)
        raw = original[-1]
        cfg = json.loads(raw, object_pairs_hook=unique)
        ib = cfg['inbounds'][0]
        # The panel checks the master locally. Only a digest of the *entire*
        # regenerated node config minus DNS crosses SSH, never tunnel keys.
        cfg.pop('dns')
        baseline = raw if master else json.dumps(cfg, sort_keys=True, separators=(',',':')).encode()
        require(digest(baseline) == req['expected'])
        previous, new = dns_candidate(raw, servers)
        pid = dns_pid(master, ib)
        if recover:
            original, pid = recover_dns(req['inspect'], journal, original, servers, master, ib, pid)
            raw = original[-1]
            previous, new = dns_candidate(raw, servers)
        prior = interrupted(journal, original, new)
        journal_id = digest(prior[-1]) if prior else None
        revision = digest(json.dumps([pid, original[:-1], digest(raw), digest(new), journal_id]).encode())
        if 'inspect' in req:
            require(not op)
            outcome = dns_outcome(req['inspect'], journal, raw, servers)
            if outcome == 'committed':
                probe_dns(servers)
            require(xray_snapshot(XRAY_CONFIG) == original and dns_pid(master, ib) == pid)
            require(dns_outcome(req['inspect'], journal, raw, servers) == outcome)
            if reconcile and prior:
                # The vote or rollback completed, but power failed before unlink.
                # Only the owner-confirmed pass may retire this exact intent.
                receipt = fingerprint(journal.lstat())
                require(xray_snapshot(journal) == prior and not cancelled)
                remove_checked(journal, receipt, prior[-1])
                durable(parent)
                revision = digest(json.dumps([pid, original[:-1], digest(raw), digest(new), None]).encode())
            if recover:
                require(outcome == 'reverted')
                outcome = 'restored'
            print(json.dumps(dict(outcome=outcome, revision=revision)), flush=True)
            return
        probe_dns(servers)
        require(xray_snapshot(XRAY_CONFIG) == original and dns_pid(master, ib) == pid)
        print(json.dumps(dict(previous=previous, revision=revision, old=digest(raw), candidate=digest(new))), flush=True)
        if not op:
            return
        pending, done = reality_paths(op)
        require(not trusted(pending, True) and not trusted(done, True))
        require(receive_dns() == 'begin' and dns_pid(master, ib) == pid)
        require(xray_snapshot(XRAY_CONFIG) == original)
        require(interrupted(journal, original, new) == prior)
        # Pin both inodes before the exchange, not after restart. Recovery
        # can then distinguish an interrupted exchange from an unrelated edit.
        staged = None

        def persist_candidate(candidate):
            nonlocal staged
            require(interrupted(journal, original, new) == prior)
            durable(pending)
            atomic(journal, json.dumps([op, original[:-1], digest(raw), digest(new), candidate[:-1]]), 0o600)
            durable(journal)
            durable(parent)
            staged = candidate

        undo = ExitStack()
        try:
            vote = prepare_xray(original, new, undo, op, on_staged=persist_candidate)
            durable(pending)
            durable(parent)
            live = dns_pid(master, ib)
            candidate = xray_snapshot(XRAY_CONFIG)
            require(live != pid and candidate == staged and candidate[-1] == new)
            require(xray_snapshot(pending/'config.json') == original)
            print('applied', flush=True)
            require(receive_dns() == 'check')
            probe_dns(servers)
            require(dns_pid(master, ib) == live and xray_snapshot(XRAY_CONFIG) == candidate)
            require(xray_snapshot(pending / 'config.json') == original and remaining() > 5)
            print('verified', flush=True)
            require(receive_dns() == op and dns_pid(master, ib) == live and not cancelled)
            vote()
            undo.pop_all()
        except BaseException:
            for sig in STOP_SIGNALS:
                signal.signal(sig, signal.SIG_IGN)
            deadline, cancelled = time.monotonic()+25, False
            undo.close()
            require(not trusted(pending, True) and not trusted(done, True))
            require(xray_snapshot(XRAY_CONFIG) == original)
            dns_pid(master, ib)
            if staged is None:
                require(interrupted(journal, original, new) == prior)
            elif prior:
                atomic(journal, prior[-1].decode(), 0o600)
                durable(journal)
            else:
                journal.unlink()
            durable(parent)
            print('rolled-back', flush=True)
            return
        # A lost final reply can never authorize a second exchange.
        durable(parent)
        require(xray_snapshot(XRAY_CONFIG) == candidate and dns_pid(master, ib) == live)
        journal.unlink()
        durable(parent)
        print('committed', flush=True)


if __name__ == "__main__":
    try:
        dns_transaction()
    except BaseException:
        sys.exit(1)
