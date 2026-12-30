"""XKIT master only. The caller validates the domain and owns the nginx lock."""
import http.client
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time

ACTION, DOMAIN = sys.argv[1:]
LE = Path('/etc/letsencrypt')
LIVE = LE / 'live' / DOMAIN
ARCHIVE = LE / 'archive' / DOMAIN
CONF = LE / 'renewal' / (DOMAIN + '.conf')
WEB = Path('/var/www/xkit-acme')
CHALLENGE = WEB / '.well-known/acme-challenge'
HOOK = LE / 'renewal-hooks/deploy/xkit-panel-nginx'
SCRIPT = f'''#!/bin/sh
[ "$RENEWED_LINEAGE" = "{LIVE}" ] || exit 0
/usr/sbin/nginx -t && /usr/bin/systemctl reload nginx
'''.encode()
PEMS = ('cert', 'chain', 'fullchain', 'privkey')
CUSTOM = 'Обнаружены пользовательские настройки Certbot или hook. Проверьте продление вручную'
UNSAFE = 'Небезопасный путь, владелец или права файлов продления'
MIXED = 'Обнаружен deploy hook XKIT без webroot XKIT. Проверьте продление вручную'
TIMER = 'certbot.timer не активен или не включён'


class Refuse(Exception):
    pass


def require(condition, reason=CUSTOM):
    if not condition:
        raise Refuse(reason)


def trusted(path, directory=False):
    # Check every component before descending; never follow an unexpected link.
    for p in (*reversed(list(path.parents)[:-1]), path):
        try:
            st = p.lstat()
        except FileNotFoundError:
            return False
        kind = stat.S_ISDIR(st.st_mode) if directory or p != path else (
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= 1024 * 1024)
        require(kind and not st.st_uid and not st.st_mode & 0o7022, UNSAFE)
    return True


def lines(path):
    for line in path.read_text(encoding='ascii').split('\n'):
        line = line.strip(' \t\r')
        if line and not line.startswith('#'):
            yield line


def certbot_version(value, reason):
    require(value and re.fullmatch(r'[1-4](?:\.(?:0|[1-9][0-9]{0,2})){2}', value), reason)
    return tuple(map(int, value.split('.')))


def compatible(auth):
    # The system Python also runs the packaged Certbot. Do not execute it or
    # load any plugin just to decide whether to offer a migration.
    from importlib import metadata
    from shutil import which
    command = which('certbot')
    require(command and not Path(command).is_symlink(), 'Не найден штатный исполняемый файл Certbot')
    try:
        version = metadata.version('certbot')
        plugins = [ep for group in ('certbot.plugins', 'letsencrypt.plugins')
                   for ep in metadata.entry_points(group=group)]
    except (ImportError, OSError, ValueError, TypeError):
        raise Refuse('Не удалось проверить системный пакет Certbot')
    # reconfigure first shipped in 2.3; reject unrecognised major versions.
    minimum = (2, 0, 0) if auth == 'webroot' else (2, 3, 0)
    reason = 'Не поддерживается установленная версия Certbot. Проверьте продление вручную'
    installed = certbot_version(version, reason)
    require(installed >= minimum, reason)
    # "none" is a plugin name, not a reserved switch in Certbot 4.
    require([ep.value for ep in plugins if ep.name == 'webroot'] ==
            ['certbot._internal.plugins.webroot:Authenticator'] and
            (auth != 'nginx' or not any(ep.name == 'none' for ep in plugins)),
            'Не подтверждены штатные плагины Certbot для webroot')
    return installed


def settings(path=CONF):
    # Only the small ConfigObj subset written by certonly. No interpolation,
    # arbitrary hooks, alternative ACME servers, plugins or extra domains.
    sections = [{}]
    for line in lines(path):
        if (len(sections), line) in ((1, '[renewalparams]'), (2, '[[webroot_map]]')):
            sections.append({})
            continue
        key, sep, value = line.partition('=')
        key = key.strip()
        require(sep and key not in sections[-1])
        sections[-1][key] = value.strip()
    require(len(sections) >= 2)
    paths, params = sections[:2]
    written = paths.pop('version', '')
    expected = {key: str(LIVE / (key + '.pem')) for key in PEMS}
    require(paths == dict(expected, archive_dir=str(ARCHIVE)), 'Не совпадают пути сертификата Certbot для этого домена')
    auth = params.pop('authenticator', '')
    installer = params.pop('installer', 'None')
    require(auth in ('nginx', 'standalone', 'webroot') and
            (installer == 'None' or (auth == 'nginx' and installer == 'nginx')),
            'Не поддерживается пользовательская пара authenticator/installer Certbot')
    account = params.pop('account', '')
    key_type = params.pop('key_type', 'rsa')
    require(re.fullmatch('[0-9a-f]{32}', account), 'Не подтверждён аккаунт Certbot')
    require(params.pop('server', '') == 'https://acme-v02.api.letsencrypt.org/directory',
            'Не подтверждён основной сервер Let’s Encrypt')
    require(key_type in ('rsa', 'ecdsa') and params.pop('autorenew', 'True') == 'True')
    if auth == 'webroot':
        require('webroot_path' in params, 'В конфигурации Certbot не задан webroot')
        require(params.pop('webroot_path') in (str(WEB) + ',', str(WEB) + '/,'))
        # -w supplies the fallback for every challenge; a reused staging
        # authorization can leave the generated webroot_map empty.
        require(len(sections) == 3 and sections[2] in ({}, {DOMAIN: str(WEB)}, {DOMAIN: str(WEB) + '/'}))
    else:
        require(len(sections) == 2, 'Смешаны настройки webroot и другого плагина Certbot')
    require(not params)
    reason = 'Не поддерживается версия файла продления Certbot'
    require(certbot_version(written, reason) <= compatible(auth), reason)
    return auth, account, key_type


def inspect_files():
    allowed = {'max-log-backups': '0', 'preconfigured-renewal': 'True'}
    for cli in (LE / 'cli.ini', Path('/root/.config/letsencrypt/cli.ini')):
        if trusted(cli):
            for line in lines(cli):
                k, sep, v = line.partition('=')
                require(sep and allowed.pop(k.strip(), None) == v.strip())
        allowed.pop('preconfigured-renewal', None)
    for kind in ('pre', 'post', 'deploy'):
        directory = LE / 'renewal-hooks' / kind
        if trusted(directory, True):
            require(all(p == HOOK for p in directory.iterdir()))
    hook = trusted(HOOK)
    if hook:
        require(HOOK.read_bytes() == SCRIPT and HOOK.stat().st_mode & 0o100)
    for parent in (CONF.parent, LIVE.parent, ARCHIVE.parent):
        if trusted(parent, True):
            for p in parent.iterdir():
                name = p.stem if parent == CONF.parent and p.suffix == '.conf' else p.name
                require(not re.fullmatch(re.escape(DOMAIN) + r'-[0-9]+', name.lower()),
                        'Несколько сертификатов одного домена. Проверьте Certbot вручную')
    require(not trusted(Path(str(CONF) + '.new')))
    return hook


def port_busy():
    # No bind/connect probe in Doctor. A busy port is a conflict regardless
    # of whether its listener is nginx or a different service.
    for table in ('tcp', 'tcp6'):
        try:
            for row in (Path('/proc/net') / table).read_text().splitlines()[1:]:
                fields = row.split()
                if len(fields) >= 4 and fields[1].endswith(':0050') and fields[3] == '0A':
                    return True
        except OSError:
            pass
    return False


def preflight():
    require(not trusted(BACKUP), 'Найден резерв незавершённой настройки. Проверьте Certbot и renewal/.xkit-panel-backup вручную')
    return inspect_files()


def inspect():
    hook = preflight()
    if not trusted(CONF):
        return 'unknown:Схема продления неизвестна: нет одноимённой конфигурации Certbot'
    auth, _, _ = settings()
    require(auth == 'webroot' or not hook, MIXED)
    warnings = []
    if auth == 'standalone':
        conflict = 'TCP 80 занят (например, nginx)' if port_busy() else 'при работающем nginx нужен свободный TCP 80'
        warnings.append('Certbot standalone без pre/post hooks: ' + conflict)
    elif auth == 'nginx':
        verify_names()
        warnings.append('Certbot использует плагин nginx, а не webroot XKIT')
    elif not trusted(CHALLENGE, True):
        warnings.append('Нет каталога проверки webroot XKIT')
    if not hook and auth != 'nginx':
        warnings.append('нет deploy hook для перезагрузки nginx')
    try:
        if schedule() != ['enabled', 'active']:
            warnings.append(TIMER)
    except (Refuse, OSError, subprocess.SubprocessError):
        warnings.append(SERVICE)
    if warnings:
        return 'warn:' + '; '.join(warnings)
    verify_names()
    return 'ok:Настроены webroot XKIT, deploy hook nginx и certbot.timer. Фактическое продление не проверялось'


NAMES = 'Не подтверждено единственное доменное имя в SAN и соответствие CN сертификата Certbot'
CERT = 'Не подтверждены действующая цепочка доверия и ключ сертификата'
BROKEN = 'Неполный или нестандартный архив и ссылки Certbot'
CHANGED = 'Настройки или сертификат изменились во время проверки. Проверьте Certbot вручную'
BACKUP = LE / 'renewal' / '.xkit-panel-backup'


def certificate(path):
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    data = path.read_bytes()
    cert = x509.load_pem_x509_certificate(data)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    pem = cert.public_bytes(Encoding.PEM)
    require(data.startswith(pem) if path.name.startswith('fullchain') else data == pem, NAMES)
    # Certbot also adds the subject CN to the next request, even with SAN.
    common = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    require(len(common) <= 1 and len(names) > 0, NAMES)
    result = list(names)
    if common and x509.DNSName(common[0].value) not in result:
        result.append(x509.DNSName(common[0].value))
    return result


def reject_aliases():
    # --cert-name need not be the DNS name. Inspect only other lineages'
    # public leaf files, never their private keys or plugin credentials.
    from cryptography import x509
    for other in CONF.parent.iterdir():
        if other == CONF or not other.name.endswith('.conf'):
            continue
        reason = 'Не удалось исключить дубли сертификата домена. Проверьте Certbot вручную'
        require(trusted(other) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', other.stem), reason)
        link = LE / 'live' / other.stem / 'cert.pem'
        fields = (line.partition('=') for line in lines(other))
        require([v.strip() for k, _, v in fields if k.strip() == 'cert'] == [str(link)], reason)
        require(trusted(link.parent, True) and link.is_symlink() and not link.lstat().st_uid, reason)
        target = LE / 'archive' / other.stem / Path(os.readlink(link)).name
        require(re.fullmatch(r'cert[1-9][0-9]*\.pem', target.name) and
                os.readlink(link) in (str(target), os.path.relpath(target, link.parent)) and trusted(target), reason)
        require(all(not isinstance(n, x509.DNSName) or n.value.lower() != DOMAIN
                    for n in certificate(target)), reason)


def check_chain(cert, chain, key_type):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import Encoding
    child = x509.load_pem_x509_certificate(cert.read_bytes())
    expected = ec.EllipticCurvePublicKey if key_type == 'ecdsa' else rsa.RSAPublicKey
    require(isinstance(child.public_key(), expected), CERT)
    remaining = chain.read_bytes()
    require(remaining, CERT)
    while remaining:
        issuer = x509.load_pem_x509_certificate(remaining)
        pem = issuer.public_bytes(Encoding.PEM)
        require(remaining.startswith(pem) and child.issuer == issuer.subject and
                issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, CERT)
        remaining = remaining[len(pem):]
        child = issuer


def lineage_files():
    require(trusted(LIVE, True) and trusted(ARCHIVE, True), BROKEN)
    require(all(p.name in {k + '.pem' for k in PEMS} | {'README'} for p in LIVE.iterdir()), BROKEN)
    trusted(LIVE / 'README')
    latest = 0
    for p in ARCHIVE.iterdir():
        match = re.fullmatch(r'(cert|chain|privkey|fullchain)([1-9][0-9]*)\.pem', p.name)
        require(match and trusted(p), BROKEN)
        latest = max(latest, int(match[2]))
        if match[1] == 'privkey':
            require(not p.stat().st_mode & 0o077, UNSAFE)
    for key in PEMS:
        link = LIVE / (key + '.pem')
        target = ARCHIVE / (key + str(latest) + '.pem')
        require(latest and link.is_symlink() and not link.lstat().st_uid and
                os.readlink(link) in (str(target), os.path.relpath(target, LIVE)) and
                trusted(target) and link.resolve(strict=True) == target, BROKEN)
    return latest


def verify_names():
    # Shared read-only gate: inspect never loads private keys or runs openssl.
    from cryptography import x509
    latest = lineage_files()
    reject_aliases()
    for p in ARCHIVE.iterdir():
        if p.name.startswith(('cert', 'fullchain')):
            require(trusted(p) and certificate(p) == [x509.DNSName(DOMAIN)], NAMES)
    return latest


def verify_lineage(key_type):
    latest = verify_names()
    cert, chain, full, key = [LIVE / (name + '.pem') for name in PEMS]
    require(full.read_bytes() == cert.read_bytes() + chain.read_bytes(), CERT)
    check_chain(cert, chain, key_type)
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(full, key, password=b'')
    subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname', DOMAIN,
                    '-untrusted', str(chain), str(cert)], check=True, timeout=4,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return latest, full.read_bytes()


def checked_certificate(key_type):
    try:
        return verify_lineage(key_type)
    except Refuse:
        raise
    except Exception:
        raise Refuse(CERT)


def challenge(address='127.0.0.1'):
    error = 'nginx не отдал проверочный файл webroot на TCP 80 без перенаправления'
    with tempfile.NamedTemporaryFile(dir=CHALLENGE) as probe:
        value = os.urandom(32).hex().encode()
        probe.write(value)
        probe.flush()
        os.fchmod(probe.fileno(), 0o644)
        for _ in range(3):
            conn = http.client.HTTPConnection(address, 80, timeout=2)
            try:
                conn.request('GET', '/.well-known/acme-challenge/' + Path(probe.name).name,
                             headers={'Host': DOMAIN})
                response = conn.getresponse()
                require(response.status == 200 and response.read(len(value) + 1) == value, error)
            except (OSError, http.client.HTTPException):
                raise Refuse(error)
            finally:
                conn.close()
            time.sleep(.1)


cancelled = False


def cancel(*_):
    global cancelled
    cancelled = True


def certbot(auth, prefix=()):
    # reconfigure internally tests a copy against staging. Passing --staging
    # explicitly would ask Certbot to change the production ACME server.
    if auth in ('standalone', 'nginx'):
        args = ['reconfigure', '--cert-name', DOMAIN, '--webroot', '-w', str(WEB)]
        if auth == 'nginx':
            args += ['--installer', 'none']
    else:
        args = ['renew', '--cert-name', DOMAIN, '--dry-run', '--no-random-sleep-on-renew']
    args += ['--non-interactive', '--no-directory-hooks', '-q']
    fail = 'Certbot ' + args[0] + ': не пройдена проверка staging; проверьте версию Certbot, DNS и доступность TCP 80'
    require(not cancelled, CHANGED)
    with subprocess.Popen([*prefix, 'certbot', *args], start_new_session=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        deadline = time.monotonic() + 180
        while proc.poll() is None:
            if cancelled or time.monotonic() >= deadline:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise Refuse(fail)
            time.sleep(.1)
        require(not proc.returncode, fail)


def snapshot():
    if not trusted(CONF):
        return None
    st = CONF.stat()
    return CONF.read_bytes(), stat.S_IMODE(st.st_mode), st.st_dev, st.st_ino, st.st_ctime_ns
