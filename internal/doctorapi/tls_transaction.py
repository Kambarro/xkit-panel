
# Embedded immediately after renewal.py. No vhost or account data in argv or logs.
import fcntl
import hashlib
import json
from contextlib import contextmanager

SITE = Path('/etc/nginx/conf.d/xkit-panel.conf')
STATE = Path('/var/lib/xkit-tls')
PENDING = STATE / 'pending.json'
FILES = {'site': SITE, 'certbot': CONF, 'hook': HOOK}
DIRECTORIES = [WEB, WEB / '.well-known', CHALLENGE, HOOK.parent.parent, HOOK.parent]
CLI_FILES = [LE / 'cli.ini', Path('/root/.config/letsencrypt/cli.ini')]
TIMER_LINK = Path('/etc/systemd/system/timers.target.wants/certbot.timer')
TIMER_UNIT = Path('/usr/lib/systemd/system/certbot.timer')
RECOVERY = 'Настройка TLS прервана. Не удалось подтвердить откат. Проверьте защищённый резерв /var/lib/xkit-tls и изменения вручную'
BUSY = 'Certbot уже запущен или его блокировка недоступна. Повторите проверку позже'
NGINX = 'Не подтверждены штатный сайт nginx и его конфигурация. Изменения не применены'
SERVICE = 'Не подтверждено штатное расписание Certbot. Проверьте certbot.timer и certbot.service'
TIMER_REVIEW = 'Откат TLS не подтверждён. XKIT не остановил certbot.timer. Проверьте расписание и резерв /var/lib/xkit-tls'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    s = path.lstat()
    return [s.st_dev, s.st_ino, stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid]


def fingerprint(path):
    if not trusted(path):
        return None
    before = identity(path)
    checksum = digest(path.read_bytes())
    require(before == identity(path), CHANGED)
    return before + [checksum]


def units(*args, codes=(0,)):
    p = subprocess.run(['systemctl', *args], timeout=8, capture_output=True)
    require(p.returncode in codes, SERVICE)
    return p.stdout.decode('ascii').strip()


def schedule(check_next=True):
    enabled = units('is-enabled', 'certbot.timer', codes=(0, 1))
    active = units('is-active', 'certbot.timer', codes=(0, 3))
    require(enabled in ('enabled', 'disabled') and active in ('active', 'inactive'), SERVICE)
    if check_next and active == 'active':
        nxt = units('show', '-p', 'NextElapseUSecRealtime', '--value', 'certbot.timer')
        require(nxt not in ('', '0', 'n/a', 'infinity'), SERVICE)
    return [enabled, active]


def timer_owner():
    # Never activate a masked or overridden job, nor renew other sites along with ours.
    require(not any(p != CONF for p in CONF.parent.glob('*.conf')), 'Таймер Certbot общий для нескольких сертификатов. Проверьте расписание вручную')
    evidence = []
    for unit in ('certbot.timer', 'certbot.service'):
        raw = units('show', '--all', '-p', 'LoadState,FragmentPath,DropInPaths,NeedDaemonReload', unit)
        fields = dict(line.split('=', 1) for line in raw.splitlines())
        path = Path('/usr/lib/systemd/system') / unit
        require(fields.pop('FragmentPath', '') in (str(path), '/lib/systemd/system/' + unit) and
                fields == {'LoadState': 'loaded', 'DropInPaths': '', 'NeedDaemonReload': 'no'} and trusted(path), SERVICE)
        options = [v for v in lines(path) if not v.startswith(('Description=', 'Documentation='))]
        if unit.endswith('timer'):
            require(options == ['[Unit]', '[Timer]', 'OnCalendar=*-*-* 00,12:00:00', 'RandomizedDelaySec=43200', 'Persistent=true', '[Install]', 'WantedBy=timers.target'], SERVICE)
        else:
            require(options in (['[Unit]', '[Service]', 'Type=oneshot', 'ExecStart=/usr/bin/certbot -q renew' + suffix, 'PrivateTmp=true']
                                for suffix in ('', ' --no-random-sleep-on-renew')), SERVICE)
        evidence.append(fingerprint(path))
    return evidence


def link_proof(path):
    s = path.lstat()
    require(stat.S_ISLNK(s.st_mode) and not s.st_uid and path.resolve(strict=True) == TIMER_UNIT, SERVICE)
    target = os.readlink(path)
    after = path.lstat()
    require(os.path.samestat(s, after) and s.st_ctime_ns == after.st_ctime_ns, CHANGED)
    return [s.st_dev, s.st_ino, s.st_ctime_ns, target]


def moved_link(mark, previous):
    # rename changes ctime, never the inode or the symlink contents.
    return mark[:2] == previous[:2] and mark[3] == previous[3] == str(TIMER_UNIT)


def timer_proof(timer):
    # A restart or a new enable can produce exactly the same two status strings.
    require(trusted(TIMER_LINK.parent, True), SERVICE)
    link = run = None
    if timer[0] == 'enabled':
        link = link_proof(TIMER_LINK)
    else:
        require(not os.path.lexists(TIMER_LINK), SERVICE)
    if timer[1] == 'active':
        invocation = units('show', '-p', 'InvocationID', '--value', 'certbot.timer')
        entered = units('show', '-p', 'ActiveEnterTimestampMonotonic', '--value', 'certbot.timer')
        require(re.fullmatch('[a-f0-9]{32}', invocation) and int(invocation, 16) and entered.isdigit(), SERVICE)
        run = [invocation, int(entered)]
    return [link, run]


def directory_marks():
    return {str(p): identity(p) if trusted(p, True) else None for p in DIRECTORIES}


def plan_data(req):
    require(not trusted(PENDING), RECOVERY)
    files = {k: fingerprint(p) for k, p in FILES.items()}
    cli = [fingerprint(p) for p in CLI_FILES]
    dirs = directory_marks()
    hook = preflight()
    initial = snapshot()
    require(initial and trusted(SITE) and SITE.read_bytes() == req['old'].encode(), CHANGED)
    config = settings()
    auth = config[0]
    require(auth == 'webroot' or not hook, MIXED)
    version = verify_names()
    timer = schedule()
    start = timer != ['enabled', 'active']
    owner = timer_owner() if start else []
    flags = [req['old'] != req['new'], auth != 'webroot', not hook, dirs[str(CHALLENGE)] is None, start]
    require(not req.get('bootstrap') or not (flags[0] or flags[1]), CHANGED)
    approved = dict(files=files, cli=cli, parents=dirs, timer=timer, owner=owner, flags=flags,
                    initial=timer_proof(timer) if start else None,
                    version=version, leaf=fingerprint(ARCHIVE / f'cert{version}.pem'))
    evidence = [DOMAIN, req['old'], req['new'], req.get('companions'), req.get('bootstrap'), approved, config]
    require(snapshot() == initial and files == {k: fingerprint(p) for k, p in FILES.items()} and
            dirs == directory_marks() and cli == [fingerprint(p) for p in CLI_FILES], CHANGED)
    return digest(json.dumps(evidence).encode()), approved, config


def plan(req):
    stamp, approved, _ = plan_data(req)
    return stamp + ':' + ''.join(str(int(v)) for v in approved['flags'])


@contextmanager
def exclusive():
    # Certbot on Unix takes a nonblocking POSIX record lock, not flock(2).
    require(trusted(LE, True), BROKEN)
    name = LE / '.certbot.lock'
    trusted(name)
    try:
        with open(name, 'ab', opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW, 0o600)) as f:
            fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(os.path.samestat(os.fstat(f.fileno()), name.lstat()), BUSY)
            yield
    except BlockingIOError:
        raise Refuse(BUSY)


def sync_dir(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def store_file(path, data, mode=0o600, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            if replace:
                os.replace(f.name, path)
            else:
                os.link(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)
    sync_dir(path.parent)


def journal(tx):
    store_file(PENDING, json.dumps(tx).encode(), replace=True)


def archive(tx):
    require(re.fullmatch('[a-f0-9]{32}', tx['id']) and tx['domain'] == DOMAIN, RECOVERY)
    return STATE / tx['id']


def check_inputs(tx, expected=None):
    timer = expected or tx['timer']
    require(schedule() == timer, CHANGED)
    if tx['owner']:
        require(timer_owner() == tx['owner'] and timer_proof(timer) == tx.get('result', tx['initial']), CHANGED)
    require(directory_marks() == {**tx['parents'], **tx['dirs']} and
            tx['cli'] == [fingerprint(p) for p in CLI_FILES] and
            tx['leaf'] == fingerprint(ARCHIVE / f"cert{tx['version']}.pem"), CHANGED)
    unchanged(tx)


def begin(req, approved):
    tx = dict(id=os.urandom(16).hex(), domain=DOMAIN, dirs={}, writes={}, units=[], **approved)
    check_inputs(tx)
    if not trusted(STATE, True):
        STATE.mkdir(mode=0o700)
        sync_dir(STATE.parent)
    require(trusted(STATE, True) and STATE.stat().st_mode & 0o777 == 0o700, UNSAFE)
    directory = archive(tx)
    directory.mkdir(mode=0o700)
    for key, path in FILES.items():
        old = tx['files'][key]
        if old:
            data = path.read_bytes()
            require(digest(data) == old[-1] and old == fingerprint(path), CHANGED)
            store_file(directory / key, data)
    stamp, current, _ = plan_data(req)
    require(not cancelled and stamp == req['stamp'] and current == approved, CHANGED)
    store_file(directory / 'original.json', json.dumps(tx).encode())
    store_file(PENDING, json.dumps(tx).encode())
    return tx


def mkdir_owned(tx, path):
    require(directory_marks() == {**tx['parents'], **tx['dirs']}, CHANGED)
    if tx['parents'][str(path)] is None:
        path.mkdir(mode=0o755)
        tx['dirs'][str(path)] = identity(path)
        journal(tx)
        sync_dir(path.parent)


def rename_checked(src, dst, exchange=False):
    import ctypes
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    # RENAME_EXCHANGE or RENAME_NOREPLACE; never fall back to clobbering rename.
    require(rename(-100, bytes(src), -100, bytes(dst), 2 if exchange else 1) == 0, CHANGED)
    sync_dir(dst.parent)
    if src.parent != dst.parent:
        sync_dir(src.parent)


def stage_path(tx, path, restore):
    parent = path.parent.parent if path in (HOOK, TIMER_LINK) else path.parent
    return parent / ('.xkit-' + tx['id'] + ('-restore' if restore else '-new'))


def finish_exchange(path, stage, expected, mark):
    # Also called on recovery after SIGKILL between the swap and this check.
    try:
        require(fingerprint(stage) == expected, RECOVERY)
    except Exception:
        if fingerprint(path) == mark:
            rename_checked(stage, path, exchange=True)
        raise Refuse(RECOVERY)
    require(fingerprint(path) == mark, RECOVERY)
    stage.unlink()
    sync_dir(stage.parent)


def replace_owned(tx, key, data, restore=False):
    if not restore:
        check_inputs(tx)
        require(tx['flags'][('site', 'certbot', 'hook').index(key)], CHANGED)
    path, old = FILES[key], tx['files'][key]
    mode = old[2] if old else 0o755
    stage = stage_path(tx, path, restore)
    expected = tx['writes'][key] if restore else old
    require(fingerprint(path) == expected, CHANGED)
    store_file(stage, data, mode)
    if old:
        os.chown(stage, old[3], old[4])
    mark = fingerprint(stage)
    require(mark and mark[-1] == digest(data), CHANGED)
    tx.setdefault('restores' if restore else 'writes', {})[key] = mark
    journal(tx)  # identify our inode before it can become visible
    require(fingerprint(path) == expected and fingerprint(stage) == mark, CHANGED)
    rename_checked(stage, path, exchange=expected is not None)
    if expected is not None:
        finish_exchange(path, stage, expected, mark)
    require(fingerprint(path) == mark, CHANGED)


def nginx_dump(content):
    test = subprocess.run(['nginx', '-t'], capture_output=True, timeout=6)
    require(test.returncode == 0 and b'conflicting server name' not in test.stderr, NGINX)
    dump = subprocess.run(['nginx', '-T'], capture_output=True, timeout=6)
    part = b'# configuration file ' + bytes(SITE) + b':\n' + content + b'\n'
    require(dump.returncode == 0 and dump.stdout.count(part) == 1 and b'conflicting server name' not in dump.stderr, NGINX)
    return digest(dump.stdout.replace(part, b'', 1))


def nginx_generation():
    # The nginx -s reload exit status only proves signal delivery.
    try:
        pid = Path('/run/nginx.pid').read_text('ascii').strip()
        require(pid.isdecimal() and int(pid) > 1, NGINX)
        master = Path('/proc') / pid
        require((master / 'exe').samefile('/usr/sbin/nginx') and
                (master / 'cmdline').read_bytes().startswith(b'nginx: master process '), NGINX)
        workers = set()
        for child in (master / 'task' / pid / 'children').read_text('ascii').split():
            try:
                if (Path('/proc') / child / 'cmdline').read_bytes().rstrip(b'\0') == b'nginx: worker process':
                    workers.add(child)
            except FileNotFoundError:
                continue
        return pid, workers
    except OSError:
        raise Refuse(NGINX)


def reload_nginx(tx, data):
    require(nginx_dump(data) == tx['includes'], CHANGED)
    master, previous = nginx_generation()
    require(previous, NGINX)
    if 'site' not in tx.get('restores', {}):
        check_inputs(tx)
    proc = subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True, timeout=12)
    require(proc.returncode == 0, 'Не удалось перечитать настройки nginx')
    for _ in range(30):
        time.sleep(.1)
        current, workers = nginx_generation()
        require(current == master, NGINX)
        if workers - previous and not workers & previous:
            require(SITE.read_bytes() == data, CHANGED)
            return
    raise Refuse('Не подтверждено применение конфигурации nginx')


def save_timer_link(tx, path, mark):
    # Linux has no unlink-if-inode-matches. Move the link without replacement
    # into a private, inactive archive on the same filesystem instead. Never
    # unlink the shared name: it may have changed since our last lstat.
    directory = Path('/etc/systemd/.xkit-tls-retired')
    if not trusted(directory, True):
        directory.mkdir(mode=0o700)
        sync_dir(directory.parent)
    require(trusted(directory, True) and stat.S_IMODE(directory.stat().st_mode) == 0o700,
            RECOVERY)
    saved = directory / path.name
    removal = path == stage_path(tx, TIMER_LINK, True)
    require(path == stage_path(tx, TIMER_LINK, removal), RECOVERY)
    if 'moving' not in tx:
        require(not os.path.lexists(saved) and link_proof(path) == mark, RECOVERY)
        tx['moving'] = [removal, mark]
        journal(tx)
    require(tx['moving'] == [removal, mark], RECOVERY)
    moved_now = os.path.lexists(path)
    if moved_now:
        require(link_proof(path) == mark, RECOVERY)
        rename_checked(path, saved)
    try:
        require(moved_link(link_proof(saved), mark), RECOVERY)
    except Exception:
        # A concurrent replacement won. Return it without overwriting a newer
        # name. If both names are occupied, preserve both and keep the journal.
        # During recovery the archive itself could have been replaced. Do
        # not move a pre-existing, unverified object out of the archive.
        if moved_now:
            rename_checked(saved, path)
        raise Refuse(RECOVERY)
    if not moved_now:
        sync_dir(directory)
        sync_dir(path.parent)
    require(not os.path.lexists(path) and not os.path.lexists(TIMER_LINK), RECOVERY)
    del tx['moving']
    journal(tx)


def remove_owned(tx, path, mark):
    # Move out of service first. A concurrent replacement must be returned intact.
    retired = stage_path(tx, path, True)
    rename_checked(path, retired)
    try:
        if path == TIMER_LINK:
            proof = link_proof(retired)
            require(moved_link(proof, mark), RECOVERY)
        else:
            require(fingerprint(retired) == mark, RECOVERY)
    except Exception:
        rename_checked(retired, path)
        raise Refuse(RECOVERY)
    if path == TIMER_LINK:
        # After validating the move, never republish a later replacement.
        tx['retired'] = proof
        journal(tx)
        require(link_proof(retired) == proof and not os.path.lexists(path), RECOVERY)
        save_timer_link(tx, retired, proof)
    else:
        retired.unlink()
        sync_dir(retired.parent)
    require(not os.path.lexists(path), RECOVERY)


def restore_enable(tx):
    initial = tx['initial']
    require(initial[0] is None and trusted(TIMER_LINK.parent, True), RECOVERY)
    stage = stage_path(tx, TIMER_LINK, False)
    retired = stage_path(tx, TIMER_LINK, True)
    if 'moving' in tx:
        removal, mark = tx['moving']
        require(not os.path.lexists(TIMER_LINK), RECOVERY)
        if removal:
            require(tx.get('removing') is True and not os.path.lexists(stage) and
                    moved_link(mark, tx['result'][0]) and tx.get('retired', mark) == mark, RECOVERY)
        else:
            require(not os.path.lexists(retired) and mark == tx['timer_stage'], RECOVERY)
        save_timer_link(tx, retired if removal else stage, mark)
    if os.path.lexists(retired):
        # SIGKILL between retirement and archival. rename changes ctime; compare
        # device, inode and target, and also the post-rename receipt if durable.
        require(tx.get('removing') is True and not os.path.lexists(stage) and
                not os.path.lexists(TIMER_LINK), RECOVERY)
        mark, run = tx['result']
        proof = link_proof(retired)
        require(run == initial[1] and moved_link(proof, mark) and
                tx.get('retired', proof) == proof, RECOVERY)
        status = schedule(check_next=False)
        require(timer_proof(['disabled', status[1]]) == initial and
                link_proof(retired) == proof, RECOVERY)
        save_timer_link(tx, retired, proof)
    if os.path.lexists(stage):
        require(link_proof(stage) == tx.get('timer_stage'), RECOVERY)
        save_timer_link(tx, stage, tx['timer_stage'])
    status = schedule(check_next=False)
    # Until daemon-reload succeeds the manager can report the old enable state.
    if 'timer_stage' in tx or tx.get('removing'):
        status[0] = 'enabled' if os.path.lexists(TIMER_LINK) else 'disabled'
    current = timer_proof(status)
    require(current[1] == initial[1], RECOVERY)
    if current[0]:
        require('retired' not in tx, RECOVERY)
        if 'result' in tx:
            require(current == tx['result'], RECOVERY)
        else:  # killed between rename and recording the new ctime
            require(moved_link(current[0], tx['timer_stage']), RECOVERY)
            tx['result'] = current
        tx['removing'] = True
        journal(tx)
        require(link_proof(TIMER_LINK) == current[0], RECOVERY)
        remove_owned(tx, TIMER_LINK, current[0])
    if tx.get('removing'):
        units('daemon-reload')
    require(timer_proof(schedule(check_next=False)) == initial, RECOVERY)


def restore_timer(tx):
    # Start is idempotent. Neither its exit code nor a timestamp/InvocationID
    # tells us who started the timer. Never issue Stop, even during recovery.
    initial = tx['initial']
    retired = stage_path(tx, TIMER_LINK, True)
    while tx['units']:
        action = tx['units'][-1]
        require(timer_owner() == tx['owner'], RECOVERY)
        if action == 'enable':
            restore_enable(tx)
        else:
            require(action == 'start' and initial[1] is None and not os.path.lexists(retired), RECOVERY)
            current = timer_proof(schedule(check_next=False))
            require(current[1] is None, TIMER_REVIEW)
            # The operator may have restored the entire schedule, or stopped
            # the timer while leaving our link in place. Preserve any other link.
            if current == initial:
                return
            require(current[0] == tx['result'][0], RECOVERY)
            tx['result'] = current
        tx['units'].pop()
        journal(tx)


def restore_file(tx, directory, key):
    if key not in tx['writes']:
        return
    path, old = FILES[key], tx['files'][key]
    if key == 'hook':
        require(not os.path.lexists(stage_path(tx, path, True)), RECOVERY)
    for restoring, wanted, mark in ((False, old, tx['writes'][key]),
                                    (True, tx['writes'][key], tx.get('restores', {}).get(key))):
        stage = stage_path(tx, path, restoring)
        if not mark or not os.path.lexists(stage):
            continue
        if fingerprint(path) == mark and wanted is not None:
            finish_exchange(path, stage, wanted, mark)
        else:
            # Interrupted before publication, or after returning a foreign edit.
            require(fingerprint(stage) == mark, RECOVERY)
            stage.unlink()
            sync_dir(stage.parent)
    current = fingerprint(path)
    if current == tx['writes'][key]:
        if old:
            backup = directory / key
            require(trusted(backup) and digest(backup.read_bytes()) == old[-1], RECOVERY)
            replace_owned(tx, key, backup.read_bytes(), restore=True)
        else:
            require(key == 'hook' and path.read_bytes() == SCRIPT, RECOVERY)
            remove_owned(tx, path, current)
    else:
        require(current == old or (current and current == tx.get('restores', {}).get(key)), RECOVERY)
    if key == 'site' and fingerprint(path) != old:
        # Also covers death after restoring the old bytes but before reload.
        reload_nginx(tx, path.read_bytes())


def restore_directory(tx, path):
    if str(path) in tx['dirs'] and trusted(path, True):
        require(identity(path) == tx['dirs'][str(path)], RECOVERY)
        if not any(path.iterdir()):
            path.rmdir()


def restore(tx):
    directory = archive(tx)
    require(trusted(directory, True) and trusted(directory / 'original.json'), RECOVERY)
    origin = json.loads((directory / 'original.json').read_bytes())
    require(all(tx[k] == origin[k] for k in ('id', 'domain', 'timer', 'files')), RECOVERY)
    if 'initial' in origin:
        require(all(tx[k] == origin[k] for k in ('initial', 'owner', 'flags')), RECOVERY)
    # A foreign edit to one item must not suppress the other compensations.
    conflict = None
    steps = [(restore_timer,)] if tx['units'] else []
    steps += [(restore_file, directory, k) for k in ('hook', 'certbot', 'site')]
    steps += [(restore_directory, p) for p in reversed(DIRECTORIES)]
    for fn, *args in steps:
        try:
            fn(tx, *args)
        except Exception as exc:
            # Keep the first cause but still compensate all independent objects.
            if not conflict:
                conflict = TIMER_REVIEW if isinstance(exc, Refuse) and str(exc) == TIMER_REVIEW else RECOVERY
    if conflict:
        raise Refuse(conflict)
    PENDING.unlink()
    sync_dir(STATE)

# Certbot writes its candidate in a private mount namespace. Its own native
# lock is scoped there; the supervisor holds the real config lock throughout.
# Only the lineage is mounted read-only. Account keys never enter the backup.
SANDBOX = r"""
import ctypes, os, subprocess, sys
from pathlib import Path
if ctypes.CDLL(None).prctl(1, 9, 0, 0, 0) != 0 or os.getppid() != int(sys.argv[2]):
    sys.exit(1)
root = Path('/etc/letsencrypt')
private = Path(sys.argv[1])
def mount(*args):
    subprocess.run(['/usr/bin/mount', '-n', *args], check=True, timeout=4)
for name in ('live', 'archive'):
    dst = private / name
    dst.mkdir(mode=0o700)
    mount('--bind', root / name, dst)
    mount('-o', 'remount,bind,ro', dst)
accounts = private / 'accounts'
accounts.mkdir(mode=0o700)
mount('-t', 'tmpfs', '-o', 'mode=0700,nosuid,nodev,noexec', 'none', accounts)
# Certbot checks accounts/* before noninteractive dry-run registration.
(accounts / 'acme-staging-v02.api.letsencrypt.org').mkdir(mode=0o700)
mount('--rbind', private, root)
os.execvp(sys.argv[3], sys.argv[3:])
"""


def stage(tx, method, account, key_type):
    private = archive(tx) / 'client'
    private.mkdir(mode=0o700)
    (private / 'renewal').mkdir(mode=0o700)
    candidate = private / 'renewal' / CONF.name
    data = (archive(tx) / 'certbot').read_bytes()
    require(digest(data) == tx['files']['certbot'][-1], CHANGED)
    store_file(candidate, data)
    if tx['cli'][0]:
        data = CLI_FILES[0].read_bytes()
        require(digest(data) == tx['cli'][0][-1], CHANGED)
        store_file(private / 'cli.ini', data)
    prefix = ['/usr/bin/unshare', '--mount', '--propagation', 'private', '--',
              '/usr/bin/python3', '-IB', '-c', SANDBOX, str(private), str(os.getpid())]
    check_inputs(tx)
    certbot(method, prefix)
    require(trusted(candidate) and settings(candidate) == ('webroot', account, key_type),
            'Certbot не подтвердил webroot, отключение installer или исходный аккаунт')
    return candidate.read_bytes()


def healthy(site, leaf):
    # Never send the admin route. Verify both the actual site and panel, not just status 200.
    root = 'camo-custom' if b'root /var/www/camo-custom;' in site else 'camo'
    index = Path('/var/www') / root / 'index.html'
    msg = 'Не подтверждены доступность панели, содержимое сайта или действующий сертификат'
    require(index.is_file() and not index.is_symlink() and 0 < index.stat().st_size < 64 << 20, msg)
    expected = index.read_bytes()
    for port in (8080, 8443, 8081, 443):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        try:
            if port in (8443, 443):
                conn.connect()
                conn.sock = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt").wrap_socket(conn.sock, server_hostname=DOMAIN)
                require(conn.sock.getpeercert(binary_form=True) == leaf, msg)
            conn.request('GET', '/api/health' if port == 8080 else '/', headers={'Host': '127.0.0.1' if port == 8080 else DOMAIN})
            reply = conn.getresponse()
            require(reply.status == 200, msg)
            if port == 8080:
                health = json.loads(reply.read(8192))
                require(health.get('panel') == 'ok' and health.get('domain') == DOMAIN, msg)
            else:
                require(reply.read(len(expected) + 1) == expected, msg)
        except (OSError, ValueError, http.client.HTTPException):
            raise Refuse(msg)
        finally:
            conn.close()


def serve_challenge(site):
    for address in (['127.0.0.1', '::1'] if b'listen [::]:80;' in site else ['127.0.0.1']):
        for attempt in range(10):
            require(not cancelled, CHANGED)
            try:
                challenge(address)
                break
            except Refuse:
                if attempt == 9:
                    raise
                time.sleep(.15)


def activate_timer(tx):
    check_inputs(tx)
    if not tx['flags'][4]:
        return
    expected = tx['timer'].copy()
    for i, action in enumerate(('enable', 'start')):
        if tx['initial'][i] is not None:
            continue
        tx['units'].append(action)
        journal(tx)
        check_inputs(tx, expected)
        if action == 'enable':
            stage = stage_path(tx, TIMER_LINK, False)
            stage.symlink_to(TIMER_UNIT)
            sync_dir(stage.parent)
            mark = link_proof(stage)
            require(mark[0] == TIMER_LINK.parent.stat().st_dev and mark[3] == str(TIMER_UNIT), CHANGED)
            tx['timer_stage'] = mark
            journal(tx)
            require(link_proof(stage) == mark, CHANGED)
            rename_checked(stage, TIMER_LINK)
            published = link_proof(TIMER_LINK)
            require(moved_link(published, mark), CHANGED)
            tx['result'] = [published, tx['initial'][1]]
            journal(tx)
            units('daemon-reload')
        else:
            units(action, 'certbot.timer')
        expected[i] = ('enabled', 'active')[i]
        require(schedule() == expected and timer_owner() == tx['owner'], SERVICE)
        result = timer_proof(expected)
        require(result[1-i] == tx.get('result', tx['initial'])[1-i], CHANGED)
        if action == 'enable':
            require(result == tx['result'], CHANGED)
            del tx['timer_stage']
        tx['result'] = result
        journal(tx)


def unchanged(tx):
    require(not cancelled, CHANGED)
    for key, path in FILES.items():
        require(fingerprint(path) == tx['writes'].get(key, tx['files'][key]), CHANGED)


def execute_migration(req):
    old, new = req['old'].encode(), req['new'].encode()
    stamp, approved, config = plan_data(req)
    require(stamp == req['stamp'], CHANGED)
    method, account, key_type = config
    cert = checked_certificate(key_type)
    leaf = ssl.PEM_cert_to_DER_cert((LIVE / 'cert.pem').read_text('ascii'))
    protected = [fingerprint(ARCHIVE / f'{key}{cert[0]}.pem') for key in PEMS]
    includes = nginx_dump(old)
    if req.get('companions'):
        require(includes == req['companions'], NGINX)
    if not req.get('bootstrap'):
        healthy(old, leaf)
    tx = begin(req, approved)
    try:
        tx['includes'] = includes
        check_inputs(tx)
        require(SITE.read_bytes() == old, CHANGED)
        for path in DIRECTORIES:
            mkdir_owned(tx, path)
        unchanged(tx)
        if old != new:
            replace_owned(tx, 'site', new)
            reload_nginx(tx, new)
        serve_challenge(new)
        unchanged(tx)
        if not req.get('bootstrap'):
            healthy(new, leaf)
        candidate = stage(tx, method, account, key_type)
        unchanged(tx)
        require(nginx_dump(new) == includes and checked_certificate(key_type) == cert and
                schedule() == tx['timer'] and inspect_files() == bool(tx['files']['hook']), CHANGED)
        if method != 'webroot':
            replace_owned(tx, 'certbot', candidate)
        if not tx['files']['hook']:
            replace_owned(tx, 'hook', SCRIPT)
        activate_timer(tx)
        require(settings() == ('webroot', account, key_type), CHANGED)
        serve_challenge(new)
        if not req.get('bootstrap'):
            healthy(new, leaf)
        require(nginx_dump(new) == includes, CHANGED)
        confirm_migration(tx, key_type, cert, protected)
        PENDING.unlink()
        sync_dir(STATE)
    except Exception:
        try:
            restore(tx)
        except Refuse as exc:
            raise Refuse(TIMER_REVIEW if str(exc) == TIMER_REVIEW else RECOVERY) from exc
        except Exception:
            raise Refuse(RECOVERY)
        raise
    return 'ok:Проверка staging пройдена. Подтверждены webroot, deploy hook и расписание Certbot'


def confirm_migration(tx, key_type, cert, protected):
    import select

    # Only the lock holder can inspect its own pending transaction.
    mark = fingerprint(PENDING)
    require(mark and mark[2] == 0o600, RECOVERY)
    pending = json.loads(PENDING.read_bytes())
    require(pending['id'] == tx['id'] and pending['domain'] == DOMAIN, RECOVERY)

    def inspect_candidate():
        result = inspect()
        require(result.startswith('ok:'), 'Не удалось подтвердить автопродление после настройки')
        require(checked_certificate(key_type) == cert and
                protected == [fingerprint(ARCHIVE / f'{key}{cert[0]}.pem') for key in PEMS], CHANGED)
        check_inputs(tx, ['enabled', 'active'])
        require(fingerprint(PENDING) == mark, RECOVERY)
        return result

    print('prepared:' + tx['id'] + ':' + inspect_candidate(), flush=True)

    expected = ('commit:' + tx['id'] + '\n').encode('ascii')
    refused = 'Не получено подтверждение завершения настройки TLS'
    deadline = time.monotonic() + 15
    vote = b''
    while vote != expected:
        remaining = deadline - time.monotonic()
        require(not cancelled and remaining > 0, refused)
        if select.select([0], [], [], min(.2, remaining))[0]:
            chunk = os.read(0, len(expected) + 1)
            vote += chunk
            require(chunk and expected.startswith(vote), refused)
    require(not cancelled and time.monotonic() <= deadline, refused)
    # The Certbot lock cannot prevent operator changes while waiting for the vote.
    inspect_candidate()


def migrate(req):
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, cancel)
    require(os.geteuid() == 0, UNSAFE)
    os.umask(0o022)
    with exclusive():
        if ACTION == 'recover':
            require(trusted(PENDING) and stat.S_IMODE(PENDING.stat().st_mode) == 0o600, RECOVERY)
            restore(json.loads(PENDING.read_bytes()))
            return 'ok:Восстановлены настройки после прерванной миграции TLS'
        return execute_migration(req)


try:
    require(ACTION in ('inspect', 'plan', 'prepare', 'recover') and len(DOMAIN) <= 246 and
            re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?', DOMAIN))
    if ACTION == 'plan':
        print('ok:' + plan(json.load(sys.stdin)))
    elif ACTION == 'prepare':
        request = sys.stdin.buffer.readline(16 << 20)
        require(request.endswith(b'\n'), CHANGED)
        print(migrate(json.loads(request)))
    elif ACTION == 'recover':
        print(migrate(json.load(sys.stdin)))
    elif ACTION == 'inspect':
        require(not trusted(PENDING), RECOVERY)
        print(inspect())
except Exception as exc:
    message = str(exc) if isinstance(exc, Refuse) else 'Не удалось проверить файлы Certbot. Проверьте настройки вручную'
    if ACTION == 'inspect':
        print('warn:' + message)
    else:
        print('error:' + message)
        sys.exit(1)