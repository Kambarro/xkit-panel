
import json

XRAY_CONFIG = Path('/usr/local/etc/xray/config.json')
XRAY_BIN = Path('/usr/local/bin/xray')
XRAY_PROC = Path('/proc')


def reality_candidate(old, domain, network):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError
        return dict(pairs)

    try:
        cfg = json.loads(old, object_pairs_hook=unique)
        ib, = cfg['inbounds']
        stream = ib['streamSettings']
        reality = stream['realitySettings']
        client, = ib['settings']['clients']
        sid, = reality['shortIds']
        # Only the node defaults produced by provisionNode/ApplyTransport are ours.
        defaults = {
            'log': {'loglevel': 'warning'},
            'dns': {'queryStrategy': 'UseIPv4', 'servers': ['1.1.1.1', '8.8.8.8']},
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom', 'settings': {'domainStrategy': 'UseIPv4'}},
                          {'tag': 'blackhole', 'protocol': 'blackhole'}],
            'routing': {'domainStrategy': 'AsIs', 'rules': [
                {'type': 'field', 'port': '0-65535', 'outboundTag': 'direct'}]},
        }
        if (network not in ('tcp', 'xhttp') or domain == 'cloudflare-dns.com' or
                any(cfg[k] != defaults[k] for k in cfg if k != 'inbounds') or
                not all(isinstance(s, str) and s for s in (client['id'], sid, reality['privateKey']))):
            raise ValueError
        expected = {'network': network, 'security': 'reality', 'realitySettings': {
            'show': False, 'xver': 0, 'privateKey': reality['privateKey'], 'shortIds': [sid],
            'dest': '1.1.1.1:443', 'serverNames': ['cloudflare-dns.com']}}
        if network == 'xhttp':
            path = stream['xhttpSettings']['path']  # Already matched to the node by the master.
            if not isinstance(path, str) or not path.startswith('/'):
                raise ValueError
            expected['xhttpSettings'] = {'path': path, 'mode': 'auto'}
        if 'sockopt' in stream:
            mss = stream['sockopt']['tcpMaxSeg']
            if type(mss) is not int or not 0 < mss <= 65535:
                raise ValueError
            expected['sockopt'] = {'tcpMaxSeg': mss}
        if (type(ib['port']) is not int or reality['show'] is not False or type(reality['xver']) is not int or
                ib != {'tag': 'vless-tunnel', 'listen': '0.0.0.0', 'port': 443, 'protocol': 'vless',
                       'settings': {'clients': [{'id': client['id'], 'email': 'master-tunnel'}],
                                    'decryption': 'none'}, 'streamSettings': expected}):
            raise ValueError
        # Keep even whitespace outside the two edits; refuse ambiguous replacements.
        new = old.replace(b'"1.1.1.1:443"', b'"127.0.0.1:8443"').replace(
            b'"cloudflare-dns.com"', b'"cloudflare-dns.com", ' + json.dumps(domain).encode())
        reality['dest'] = '127.0.0.1:8443'
        reality['serverNames'].append(domain)
        if json.loads(new, object_pairs_hook=unique) != cfg:
            raise ValueError
        return new
    except (ValueError, KeyError, TypeError, RecursionError):
        raise CamoError('конфликт: нестандартная конфигурация REALITY ноды') from None


def xray_unit(cleanup=False, require_active=True):
    try:
        out = run('systemctl', 'show', '-p', 'LoadState,ActiveState,SubState,MainPID,ExecStart',
                  'xray.service', cleanup=cleanup)
        state = dict(line.split('=', 1) for line in out.splitlines())
        argv = [str(XRAY_BIN), 'run', '-config', str(XRAY_CONFIG)]
        command = f"{{ path={XRAY_BIN} ; argv[]={' '.join(argv)} ; "
        if (state['LoadState'] != 'loaded' or not trusted(XRAY_BIN) or
                not re.fullmatch(re.escape(command) + r'[^{}]+\}', state['ExecStart'])):
            raise ValueError
        if not require_active:
            return state['MainPID']
        pid = state['MainPID']
        proc = XRAY_PROC / pid
        if (state['ActiveState'] != 'active' or state['SubState'] != 'running' or
                not re.fullmatch('[1-9][0-9]*', pid) or not (proc / 'exe').samefile(XRAY_BIN) or
                (proc / 'cmdline').read_bytes() != os.fsencode('\0'.join(argv) + '\0')):
            raise ValueError
        return pid
    except (OSError, KeyError, ValueError, CamoError):
        raise CamoError('не подтверждён штатный запуск Xray ноды') from None


def xray_snapshot(path):
    try:
        if trusted(path):
            with path.open('rb') as f:
                st = os.fstat(f.fileno())
                if st.st_size <= 1 << 20:
                    return st.st_dev, st.st_ino, st.st_mode, st.st_gid, st.st_mtime_ns, f.read((1 << 20) + 1)
    except (OSError, CamoError):
        pass
    raise CamoError('изменилась конфигурация Xray ноды')


def reality_paths(operation):
    if not re.fullmatch('[A-Z2-7]{26,64}', operation):
        raise CamoError('неизвестная операция миграции')
    return (XRAY_CONFIG.parent / ('.xkit-camo-' + operation),
            XRAY_CONFIG.parent / ('.xkit-camo-done-' + operation))


def lock_migration(locks):
    # Unlike the web root, the config directory exists even before the first worker.
    if not trusted(XRAY_CONFIG.parent, True):
        raise CamoError('не подтверждён каталог конфигурации Xray ноды')
    lock_directory(locks, XRAY_CONFIG.parent)


def reality_outcome(domain, network, expected_sha256, operation):
    def present(path):
        # lexists also reports I/O errors as absence.
        try:
            os.lstat(path)
            return True
        except FileNotFoundError:
            return False

    # A running worker or an incomplete rollback is not evidence of commit.
    pending, done = reality_paths(operation)
    with ExitStack() as locks:
        lock_migration(locks)
        if trusted(SITE.parent, True):
            lock_directory(locks, SITE.parent)
        xray_unit()
        actual = xray_snapshot(XRAY_CONFIG)[-1]
        if not present(pending):
            if present(done):
                original = xray_snapshot(done / 'config.json')[-1]
                if (hashlib.sha256(original).hexdigest() == expected_sha256 and
                        actual == reality_candidate(original, domain, network)):
                    return actual
            elif hashlib.sha256(actual).hexdigest() == expected_sha256:
                return actual
        raise CamoError('итог изменения REALITY не подтверждён')


def prepare_reality(domain, network, expected_sha256, undo, operation):
    original = xray_snapshot(XRAY_CONFIG)
    old = original[-1]
    if hashlib.sha256(old).hexdigest() != expected_sha256:
        raise CamoError('изменилась конфигурация Xray ноды')
    new = reality_candidate(old, domain, network)
    return prepare_xray(original, new, undo, operation)


def prepare_xray(original, new, undo, operation, on_staged=None):
    pending, done = reality_paths(operation)
    pid = xray_unit()

    def exchange():
        # RENAME_EXCHANGE never creates a missing destination or destroys the displaced inode.
        if ctypes.CDLL(None).renameat2(-100, os.fsencode(backup), -100, os.fsencode(XRAY_CONFIG), 2):
            raise CamoError('не удалось применить конфигурацию Xray ноды')

    def replace(before, after):
        if xray_snapshot(backup) != after or xray_snapshot(XRAY_CONFIG) != before:
            raise CamoError('изменилась конфигурация Xray ноды')
        exchange()
        if after is candidate:
            stage.pop_all()  # From now on this is a backup, not a scratch directory.
        # Catch even a writer between the final check and renameat2.
        try:
            if xray_snapshot(backup) != before:
                raise CamoError('изменилась конфигурация Xray ноды')
        except CamoError:
            if xray_snapshot(XRAY_CONFIG) == after:
                exchange()
            raise

    def restart(previous, expected, cleanup=False):
        if xray_snapshot(XRAY_CONFIG) != expected:
            raise ValueError
        run('systemctl', 'restart', 'xray.service', cleanup=cleanup)
        time.sleep(.25)  # Type=simple can report running before parsing the config.
        if xray_unit(cleanup) == previous or xray_snapshot(XRAY_CONFIG) != expected:
            raise ValueError

    def rollback():
        try:
            replace(candidate, original)
            restart(xray_unit(cleanup=True, require_active=False), original, cleanup=True)
            if xray_snapshot(backup) == candidate:
                backup.unlink()
                backup.parent.rmdir()
        except (OSError, ValueError, CamoError):
            raise CamoError('откат Xray ноды не подтверждён') from None

    try:
        with ExitStack() as stage:
            pending.mkdir(mode=0o700)
            backup = pending / 'config.json'
            stage.callback(shutil.rmtree, backup.parent, ignore_errors=True)
            with backup.open('xb') as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(new)
                f.flush()
                os.fsync(f.fileno())
            candidate = xray_snapshot(backup)
            if candidate[-1] != new:
                raise ValueError
            try:
                run(str(XRAY_BIN), 'run', '-test', '-config', str(backup))
            except CamoError:
                raise CamoError('Xray ноды не принял конфигурацию REALITY') from None
            if xray_unit() != pid:
                raise CamoError('не подтверждён штатный запуск Xray ноды')
            if on_staged is not None:
                on_staged(candidate)
            replace(original, candidate)
            undo.callback(rollback)
        try:
            restart(pid, candidate)
        except CamoError:
            raise ValueError from None
    except (OSError, ValueError):
        raise CamoError('не удалось применить конфигурацию Xray ноды') from None
    digest = hashlib.sha256(new).hexdigest()

    def commit():
        xray_unit()
        if xray_snapshot(backup) != original:
            raise CamoError('изменилась конфигурация Xray ноды')
        actual = xray_snapshot(XRAY_CONFIG)
        if hashlib.sha256(actual[-1]).hexdigest() != digest or actual != candidate:
            raise CamoError('изменилась конфигурация Xray ноды')
        # The existing private backup doubles as a receipt. RENAME_NOREPLACE
        # is the last operation before disarming undo, under the publication lock.
        if ctypes.CDLL(None).renameat2(-100, os.fsencode(pending), -100, os.fsencode(done), 1):
            raise CamoError('итог изменения REALITY не подтверждён')
        return digest

    return commit