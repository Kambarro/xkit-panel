"""python3 -I -c SCRIPT DOMAIN publish[-confirm]|repair[-confirm]|check."""
from contextlib import ExitStack
import ctypes
import fcntl
import gzip
import hashlib
import http.client
import io
import os
from pathlib import Path
import re
import select
import signal
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib


class CamoError(Exception):
    pass


def verify(domain, index):
    expected = index.read_bytes()
    if not expected:
        raise CamoError("пустой index.html")
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(domain, 443, timeout=4, context=ctx)
    try:
        tcp = socket.create_connection(("127.0.0.1", 443), 4)
        conn.sock = ctx.wrap_socket(tcp, server_hostname=domain)
        conn.request("GET", "/")
        reply = conn.getresponse()
        if reply.status != 200:
            raise CamoError("HTTPS: ожидался код 200")
        if reply.length not in (None, len(expected)) or reply.read(len(expected) + 1) != expected:
            raise CamoError("HTTPS: содержимое не совпадает с index.html")
    except ssl.SSLCertVerificationError:
        raise CamoError("HTTPS: недействительный сертификат домена")
    except (OSError, http.client.HTTPException):
        raise CamoError("HTTPS: нет ответа локального nginx на TCP 443")
    finally:
        conn.close()
    return hashlib.sha256(expected).hexdigest()


MAX_SITE = 10 << 20  # Same limit as the panel's ZIP upload.
STATIC = set("html htm css js mjs json webmanifest xml txt jpg jpeg png svg ico gif webp avif bmp woff woff2 ttf eot otf pdf mp3 mp4 webm ogg wav vtt".split())


def static_path(rel, directory, mode):
    if (rel.is_absolute() or not rel.parts or len(rel.parts) > 32 or
            re.search(r"[\\\x00-\x1f]", str(rel)) or
            (any(p.startswith(".") for p in rel.parts) and
             str(rel) not in (".well-known", ".well-known/security.txt"))):
        raise CamoError("недопустимый путь сайта")
    if not directory and (mode & 0o7111 or rel.suffix[1:].lower() not in STATIC):
        raise CamoError("разрешены только статические файлы без права исполнения")


def validate_site(root):
    total = 0
    for n, file in enumerate(root.rglob("*")):
        st = file.lstat()
        directory = stat.S_ISDIR(st.st_mode)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise CamoError("небезопасные владелец или права сайта")
        static_path(file.relative_to(root), directory, st.st_mode)
        if not directory:
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise CamoError("ссылки и специальные файлы запрещены")
            with file.open("rb") as f:
                if f.read(4).startswith((b"#!", b"\x7fELF", b"MZ")):
                    raise CamoError("исполняемый файл запрещён")
            total += st.st_size
        if total > MAX_SITE or n >= 4096:
            raise CamoError("слишком большой сайт")
    index = root / "index.html"
    if not index.is_file() or not index.stat().st_size:
        raise CamoError("нужен непустой index.html в корне сайта")


def unpack(stream, stage):
    try:
        # Bound both gzip output (including tar metadata) and regular file data.
        with gzip.GzipFile(fileobj=stream) as gz:
            data = gz.read(2 * MAX_SITE + 1)
        if len(data) > 2 * MAX_SITE or not data.endswith(bytes(1024)):
            raise CamoError("слишком большой или неполный tar.gz")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            total = 0
            for n, item in enumerate(tar):
                total += item.size
                if n >= 4096 or total > MAX_SITE or item.size < 0:
                    raise CamoError("слишком большой сайт")
                if item.isdir() and item.name == ".":
                    continue
                rel = Path(item.name)
                static_path(rel, item.isdir(), item.mode)
                target = stage / rel
                if item.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and item.sparse is None:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src = tar.extractfile(item)
                    if src is None:
                        raise CamoError("неверный файл в архиве")
                    with src, target.open("xb") as out:
                        shutil.copyfileobj(src, out)
                else:
                    raise CamoError("ссылки и специальные файлы запрещены")
    except (OSError, EOFError, ValueError, tarfile.TarError, zlib.error):
        raise CamoError("ошибка распаковки tar.gz")
    for file in stage.rglob("*"):
        file.chmod(0o755 if file.is_dir() else 0o644)
    validate_site(stage)
    stage.chmod(0o755)


SITE = Path("/var/www/camo")
ACME = Path("/var/www/xkit-node-acme")
CONF = Path("/etc/nginx/conf.d/xkit-node-camo.conf")
ENABLED = Path("/etc/nginx/sites-enabled")
LE = Path("/etc/letsencrypt")
HOOK = LE / "renewal-hooks/deploy/xkit-node-camo"


def config(domain, tls):
    v6 = Path("/proc/net/if_inet6").exists()
    http6 = "listen [::]:80;" if v6 else ""
    https6 = "listen [::]:443 ssl;" if v6 else ""
    http = f"""# xkit-node-camo
server {{
    listen 80;
    {http6}
    server_name {domain};
    if ($host != {domain}) {{ return 404; }}
    location ^~ /.well-known/acme-challenge/ {{ root {ACME}; disable_symlinks on; }}
    location / {{ return 301 https://{domain}$request_uri; }}
}}
"""
    if not tls:
        return http
    return http + rf"""server {{
    listen 443 ssl;
    {https6}
    server_name {domain};
    if ($host != {domain}) {{ return 404; }}
    ssl_certificate {LE}/live/{domain}/fullchain.pem;
    ssl_certificate_key {LE}/live/{domain}/privkey.pem;
    root {SITE};
    index index.html;
    disable_symlinks on;
    add_header X-Content-Type-Options nosniff;
    location = /meta.json {{ return 404; }}
    location = /.well-known/security.txt {{ }}
    location ~ /\. {{ return 404; }}
    location / {{ try_files $uri $uri/ =404; }}
}}
"""


def deploy_hook(domain):
    return f'''#!/bin/sh
[ "$RENEWED_LINEAGE" = "{LE}/live/{domain}" ] || exit 0
nginx -t && systemctl reload nginx
'''


def trusted(path, directory=False):
    for p in (*reversed(list(path.parents)[:-1]), path):
        try:
            st = p.lstat()
        except FileNotFoundError:
            return False
        kind_ok = stat.S_ISDIR(st.st_mode) if directory or p != path else (
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
        if not kind_ok or st.st_uid or st.st_mode & 0o022:
            raise CamoError("небезопасный путь или права: " + str(p))
    return True


PEMS = ('cert', 'chain', 'fullchain', 'privkey')


def renewal_settings(data, domain, live, archive):
    # Accept only certbot's single-webroot format. Unknown options, duplicate
    # keys, alternate paths, hooks and extra sections all require manual review.
    sections = [{}]
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if (len(sections), line) in ((1, '[renewalparams]'), (2, '[[webroot_map]]')):
            sections.append({})
            continue
        key, sep, value = line.partition('=')
        key = key.strip()
        if not sep or key in sections[-1]:
            return False
        sections[-1][key] = value.strip()
    if len(sections) != 3:
        return False
    paths, params, mapping = sections
    expected = {key: str(live / (key + '.pem')) for key in PEMS}
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}', paths.pop('version', '')):
        return False
    if paths != dict(expected, archive_dir=str(archive)):
        return False
    if (params.pop('authenticator', '') != 'webroot' or
            params.pop('server', '') != 'https://acme-v02.api.letsencrypt.org/directory' or
            params.pop('installer', 'None') != 'None' or
            params.pop('autorenew', 'True') != 'True' or
            params.pop('key_type', 'rsa') not in ('ecdsa', 'rsa') or
            ('account' in params and not re.fullmatch('[0-9a-f]{32}', params.pop('account')))):
        return False
    root = params.pop('webroot_path', '')
    return (not params and root in (str(ACME) + ',', str(ACME) + '/,') and
            mapping in ({domain: str(ACME)}, {domain: str(ACME) + '/'}))


def single_name(domain, data):
    # The renewal map is not evidence of the names certbot will replace.
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(data)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if list(names) != [x509.DNSName(domain)]:
        raise CamoError('конфликт: сертификат не только для домена ноды')


def lineage(domain):
    # ConfigArgParse reads its default files even with --config /dev/null.
    for cli in (LE / 'cli.ini', Path.home() / '.config/letsencrypt/cli.ini'):
        if trusted(cli):
            for line in cli.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith('#') and not re.fullmatch(r'max-log-backups\s*=\s*0', line):
                    raise CamoError('конфликт: нестандартные настройки certbot')
    renewal = LE / "renewal" / (domain + ".conf")
    pending = renewal.with_suffix('.xkit')
    if trusted(pending):
        if trusted(renewal):
            raise CamoError('конфликт: две настройки продления сертификата')
        renewal = pending
    archive = LE / "archive" / domain
    live = LE / "live" / domain
    has_live = trusted(live, True)
    has_archive = trusted(archive, True)
    if not trusted(renewal):
        if has_live or has_archive:
            raise CamoError("конфликт: сертификат без настроек продления")
        return 'absent'
    if not renewal_settings(renewal.read_text(), domain, live, archive):
        raise CamoError("конфликт: другие настройки продления сертификата")
    # Certbot can automatically promote a previous symlink or an archived
    # version. Do not rely on just the leaf nginx currently sees.
    if has_live:
        allowed = {key + '.pem' for key in PEMS} | {'README'}
        if any(p.name not in allowed for p in live.iterdir()):
            raise CamoError('конфликт: неизвестные файлы сертификата')
        trusted(live / 'README')
    if has_archive:
        for path in archive.iterdir():
            match = re.fullmatch(r'(cert|chain|privkey|fullchain)[1-9][0-9]*\.pem', path.name)
            if not match or not trusted(path):
                raise CamoError('конфликт: посторонний файл в архиве сертификата')
            if match[1] in ('cert', 'fullchain'):
                single_name(domain, path.read_bytes())
    missing = False
    versions = set()
    for name in PEMS:
        path = live / (name + ".pem")
        if not os.path.lexists(path):
            missing = True
            continue
        if not path.is_symlink() or path.lstat().st_uid:
            raise CamoError('конфликт: некорректная ссылка сертификата')
        target = Path(os.path.abspath(live / os.readlink(path)))
        if (target.parent != archive or not re.fullmatch(name + r'[1-9][0-9]*\.pem', target.name)
                or path.resolve() != target):
            raise CamoError('конфликт: посторонняя ссылка сертификата')
        versions.add(target.stem[len(name):])
        if not trusted(target):
            missing = True
    if len(versions) > 1:
        raise CamoError('конфликт: разные версии файлов сертификата')
    if renewal == pending:
        if missing:
            raise CamoError('конфликт: неполный отложенный сертификат')
        return 'pending'
    return 'broken' if missing else 'complete'


def move_renewal(src, dst):
    # RENAME_NOREPLACE: another writer may have claimed the name during verification.
    if ctypes.CDLL(None).renameat2(-100, os.fsencode(src), -100, os.fsencode(dst), 1):
        raise CamoError('не удалось безопасно переместить настройки продления')


def issue(domain, recovering):
    state = lineage(domain)
    new = state in ('absent', 'pending')
    renewal = LE / 'renewal' / (domain + '.conf')
    pending = renewal.with_suffix('.xkit')
    with ExitStack() as undo:
        if state == 'broken':
            if not recovering:
                raise CamoError('нужен ремонт сертификата работающего сайта')
            # Certbot refuses even one dangling link. Keep the damaged lineage
            # private, including on success; never delete keys or partial output.
            backup = Path(tempfile.mkdtemp(prefix='.xkit-camo-', dir=LE))
            def put_back(path, saved):
                if os.path.lexists(path):
                    path.rename(saved.with_suffix('.partial'))
                saved.rename(path)
            for path in (renewal, LE / 'live' / domain, LE / 'archive' / domain):
                if path.exists():
                    saved = backup / path.parent.name
                    path.rename(saved)
                    undo.callback(put_back, path, saved)
        # Let certbot reuse the previous issuance, but keep new renewals out
        # of its *.conf scan until the master accepts the serving webroot.
        if state == 'pending':
            move_renewal(pending, renewal)
        try:
            run("certbot", "certonly", "--webroot", "-w", str(ACME), "--cert-name", domain,
                "-d", domain, "--keep-until-expiring", "--non-interactive", "--agree-tos",
                "--register-unsafely-without-email", "--no-directory-hooks", "-q", timeout=120)
        finally:
            complete = lineage(domain) == 'complete'
            if complete and new:
                move_renewal(renewal, pending)
        if not complete:
            raise CamoError("certbot не настроил продление сертификата")
        undo.pop_all()
        if new:
            saved, data = pending.lstat(), pending.read_bytes()
            def commit_renewal():
                if (not trusted(pending) or not os.path.samestat(saved, pending.lstat())
                        or pending.read_bytes() != data):
                    raise CamoError('изменились настройки продления сертификата')
                move_renewal(pending, renewal)
            return commit_renewal


# The master has 175 s including SSH setup, the 15 s vote and rollback.
WORK_SECONDS = 135
deadline = time.monotonic() + WORK_SECONDS
cancelled = False
watch_input = False
STOP_SIGNALS = (signal.SIGHUP, signal.SIGTERM, signal.SIGINT)


def cancel(signum, frame):
    # Never throw between a mutation and registration of its compensation.
    global cancelled
    cancelled = True


def remaining():
    left = deadline - time.monotonic()
    if cancelled or left <= 0:
        raise CamoError('публикация прервана или истекло время')
    return left


def long_command(args, timeout, env):
    # Do not let apt helpers or certbot outlive the mask or the rollback.
    end = time.monotonic() + timeout
    with subprocess.Popen(args, start_new_session=True, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        try:
            while proc.poll() is None:
                if watch_input and select.select([sys.stdin], [], [], 0)[0]:
                    stream = sys.stdin.buffer
                    if not isinstance(stream, io.BufferedReader) or not stream.peek(1):
                        raise CamoError('мастер закрыл соединение')
                left = min(remaining(), end - time.monotonic())
                if left <= 0:
                    raise subprocess.TimeoutExpired(args, timeout)
                try:
                    proc.wait(timeout=min(.25, left))
                except subprocess.TimeoutExpired:
                    pass
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
        if proc.returncode:
            raise subprocess.CalledProcessError(proc.returncode, args)


def run(*args, timeout=10, cleanup=False):
    try:
        timeout = 3 if cleanup else min(timeout, remaining())
        env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l')
        if args[0] in ('apt-get', 'certbot'):
            long_command(args, timeout, env)
            return ''
        p = subprocess.run(args, check=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        return p.stdout.decode(errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        if args[0] == "certbot":
            raise CamoError("certbot: проверьте DNS A/AAAA и доступность TCP 80")
        raise CamoError("ошибка: " + " ".join(args[:2]))


def nginx_owner(managed):
    pid = "0"
    if shutil.which("nginx"):
        pid = run("systemctl", "show", "-p", "MainPID", "--value", "nginx.service")
    if not pid.isdecimal():
        raise CamoError("не удалось определить владельца nginx")
    active = int(pid) > 0
    sockets = set()
    if active:
        proc = Path("/proc") / pid
        if not managed or (proc / "exe").resolve().name != "nginx":
            raise CamoError("конфликт: работает чужой nginx")
        sockets = {os.readlink(fd) for fd in (proc / "fd").iterdir()}
    ports = set()
    for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        if table.name == "tcp6" and not table.exists():
            continue
        for row in table.read_text().splitlines()[1:]:
            fields = row.split()
            if fields[3] != "0A":
                continue
            port = int(fields[1].split(":")[1], 16)
            if port in (80, 443):
                if "socket:[" + fields[9] + "]" not in sockets:
                    raise CamoError(f"конфликт: TCP {port} занят другой службой")
                ports.add(port)
    return active, ports


def exclusive():
    if ((trusted(ENABLED, True) and any(ENABLED.iterdir())) or
            (trusted(CONF.parent, True) and any(f != CONF for f in CONF.parent.glob("*.conf")))):
        raise CamoError("конфликт: найдены другие сайты или конфиги nginx")


def unit_state(unit, cleanup=False):
    out = run('systemctl', 'show', '-p', 'LoadState,UnitFileState,ActiveState', unit, cleanup=cleanup)
    props = dict(line.split('=', 1) for line in out.splitlines())
    if props.get('LoadState') == 'not-found' and props.get('ActiveState') == 'inactive':
        return False, False
    enabled, active = props.get('UnitFileState'), props.get('ActiveState')
    if (props.get('LoadState') != 'loaded' or enabled not in ('enabled', 'disabled') or
            active not in ('active', 'inactive', 'failed')):
        raise CamoError('неизвестное состояние ' + unit)
    return enabled == 'enabled', active == 'active'


def restore_unit(unit, before):
    enabled, active = unit_state(unit, cleanup=True)
    with ExitStack() as restore:
        if enabled != before[0]:
            restore.callback(run, 'systemctl', 'enable' if before[0] else 'disable', unit, cleanup=True)
        if active != before[1]:
            run('systemctl', 'start' if before[1] else 'stop', unit, cleanup=True)


def unmask(mask):
    if mask.is_symlink() and os.readlink(mask) == '/dev/null':
        try:
            run('systemctl', 'unmask', '--runtime', 'nginx.service', cleanup=True)
        finally:
            if mask.is_symlink() and os.readlink(mask) == '/dev/null':
                mask.unlink()
                run('systemctl', 'daemon-reload', cleanup=True)


def install():
    missing = [pkg for pkg in ("nginx", "certbot") if not shutil.which(pkg)]
    if not missing:
        return
    run("apt-get", "update", "-qq", timeout=35)
    with ExitStack() as cleanup:
        if "nginx" in missing:
            # Never let package postinst publish the distribution welcome site.
            mask = Path("/run/systemd/system/nginx.service")
            if os.path.lexists(mask) or os.path.lexists("/etc/systemd/system/nginx.service"):
                raise CamoError("конфликт: уже задан nginx.service")
            cleanup.callback(unmask, mask)
            run("systemctl", "mask", "--runtime", "nginx.service")
            if not mask.is_symlink() or os.readlink(mask) != "/dev/null":
                raise CamoError("не удалось исключить автозапуск nginx при установке")
        try:
            run("apt-get", "install", "-y", "-qq", "--no-install-recommends", *missing, timeout=65)
        finally:
            if "nginx" in missing:
                default = ENABLED / "default"
                if trusted(ENABLED, True) and default.is_symlink() and default.resolve() == Path("/etc/nginx/sites-available/default"):
                    default.unlink()
    exclusive()


def atomic(file, data, mode=0o644):
    with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as tmp:
        try:
            tmp.write(data.encode())
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.replace(tmp.name, file)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def audit(data, source=CONF):
    dump = run("nginx", "-T")
    own = f"# configuration file {source}:\n" + data.rstrip()
    other = re.sub(r"#.*", "", dump.replace(own, "", 1))
    if own not in dump or re.search(r"\bserver\s*\{|\blisten\s", other):
        raise CamoError("конфликт: nginx не подключает только наш сайт")


def activate(data, active):
    atomic(CONF, data)
    run("nginx", "-t")
    audit(data)
    run("systemctl", "reload" if active else "start", "nginx")


def wait_webroot(domain):
    # A successful nginx -s reload only acknowledges the signal. Check that
    # the new workers really serve the challenge before contacting ACME.
    directory = ACME / '.well-known/acme-challenge'
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=directory) as probe:
        value = os.urandom(24).hex().encode()
        probe.write(value)
        probe.flush()
        os.fchmod(probe.fileno(), 0o644)
        # During a graceful reload an old and a new worker can both accept.
        # Require a stable series on distinct connections, not the first 200.
        ready = 0
        for _ in range(20):
            remaining()
            conn = http.client.HTTPConnection('127.0.0.1', 80, timeout=1)
            try:
                conn.request('GET', '/.well-known/acme-challenge/' + Path(probe.name).name,
                             headers={'Host': domain})
                response = conn.getresponse()
                if response.status == 200 and response.read(len(value) + 1) == value:
                    ready += 1
                    if ready == 4:
                        return
                else:
                    ready = 0
            except (OSError, http.client.HTTPException):
                ready = 0
            finally:
                conn.close()
            time.sleep(.1)
    raise CamoError('nginx не отдаёт проверочный файл ACME')


def check(domain):
    if not trusted(CONF) or CONF.read_text() != config(domain, True):
        raise CamoError("нет конфигурации HTTPS для домена")
    if 443 not in nginx_owner(True)[1]:
        raise CamoError("nginx не слушает TCP 443")
    return verify(domain, SITE / "index.html")


def swap(src, dst):
    if not dst.exists():
        src.rename(dst)
        return
    # RENAME_EXCHANGE keeps the old tree available even if rollback itself fails.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    if rename(-100, os.fsencode(src), -100, os.fsencode(dst), 2):
        raise CamoError("не удалось атомарно заменить сайт")


def restore(old, active):
    if old is None:
        CONF.unlink(missing_ok=True)
    else:
        atomic(CONF, old)
    if active:
        run("nginx", "-t", cleanup=True)
        run("systemctl", "reload", "nginx", cleanup=True)


def stock_site():
    # Never infer ownership from the name 'default' or a page title. Require
    # the distribution conffile checksum and an empty or pristine docroot.
    link = ENABLED / 'default'
    stock = Path('/etc/nginx/sites-available/default')
    if not (trusted(ENABLED, True) and link.is_symlink() and link.lstat().st_uid == 0
            and link.resolve() == stock and trusted(stock)):
        return None
    records = run('dpkg-query', '-W', '-f=${Conffiles}', 'nginx-common')
    checksum = hashlib.md5(stock.read_bytes(), usedforsecurity=False).hexdigest()
    if not any(row.split() == [str(stock), checksum] for row in records.splitlines()):
        return None
    root = Path('/var/www/html')
    sample = Path('/usr/share/nginx/html/index.html')
    if trusted(root, True):
        for page in root.iterdir():
            if (page.name != 'index.nginx-debian.html' or not trusted(page) or
                    not trusted(sample) or page.read_bytes() != sample.read_bytes()):
                return None
    return link


def input_timeout(signum, frame):
    raise CamoError('нет подтверждения мастера или истекло время передачи')


def read_archive(repair):
    signal.alarm(30)
    try:
        header = sys.stdin.buffer.readline(10)
        if not re.fullmatch(rb'(0|[1-9][0-9]{0,7})\n', header):
            raise CamoError('неверный размер архива')
        size = int(header)
        if (not size and not repair) or size > 2 * MAX_SITE:
            raise CamoError('недопустимый размер архива')
        data = sys.stdin.buffer.read(size)
        if len(data) != size:
            raise CamoError('неполный архив')
        return io.BytesIO(data)
    finally:
        signal.alarm(0)


def await_commit(digest):
    # Bound the entire read, not just the wait for the first byte.
    for sig in STOP_SIGNALS:
        signal.signal(sig, input_timeout)
    signal.alarm(15)
    try:
        print('CAMO_VERIFY', digest, flush=True)
        if sys.stdin.buffer.readline(8) != b'commit\n':
            raise CamoError('мастер не подтвердил публикацию')
    finally:
        signal.alarm(0)
        for sig in STOP_SIGNALS:
            signal.signal(sig, cancel)


def publish(domain, stage, old, stock, repair, confirm):
    active, ports = nginx_owner(bool(old) or bool(stock))
    state = lineage(domain)
    recovering = repair and active and ports == {80, 443} and old == config(domain, True) and state in ('absent', 'broken')
    if state == 'broken' and not recovering:
        raise CamoError('нужен ремонт сертификата работающего сайта')
    if active:
        if stock:
            if ports != {80}:
                raise CamoError('конфликт: нестандартные порты nginx')
            audit(stock.read_text(), stock)
        elif recovering:
            # nginx -T opens the missing PEM. Audit with just our HTTP block
            # on disk, never reload it: the old workers still have the key.
            ctx = ssl.create_default_context()
            with socket.create_connection(('127.0.0.1', 443), 4) as tcp:
                with ctx.wrap_socket(tcp, server_hostname=domain) as tls:
                    leaf = tls.getpeercert(True)
                    if not leaf:
                        raise CamoError('не подтверждён сертификат nginx')
                    single_name(domain, ssl.DER_cert_to_PEM_cert(leaf).encode())
            http = config(domain, False)
            try:
                atomic(CONF, http)
                audit(http)
            finally:
                atomic(CONF, old)
        else:
            audit(old)
    with ExitStack() as undo:
        # Capture before postinst and register before even the first enable:
        # systemctl may change links before returning an error.
        nginx = unit_state('nginx.service')
        timer = unit_state('certbot.timer')
        if nginx[1] != active:
            raise CamoError('изменилось состояние nginx')
        undo.callback(restore_unit, 'nginx.service', nginx)
        undo.callback(restore_unit, 'certbot.timer', timer)
        if stock:
            original = os.readlink(stock)
            stock.unlink()
            def put_back():
                stock.symlink_to(original)
                if active:
                    run('nginx', '-t', cleanup=True)
                    run('systemctl', 'reload', 'nginx', cleanup=True)
            undo.callback(put_back)
        exclusive()
        install()
        CONF.parent.mkdir(parents=True, exist_ok=True)
        ACME.mkdir(exist_ok=True)
        HOOK.parent.mkdir(parents=True, exist_ok=True)
        if stock or not active or 80 not in ports:
            undo.callback(restore, old, active and not stock)
            activate(config(domain, False), active)
        wait_webroot(domain)
        commit_renewal = issue(domain, recovering)
        if 80 in ports and not stock:
            undo.callback(restore, old, active)
        if stage:
            swap(stage, SITE)
            undo.callback(swap, SITE, stage)
        activate(config(domain, True), True)
        for attempt in range(12):
            remaining()
            try:
                digest = check(domain)
                break
            except CamoError:
                if attempt == 11:
                    raise
                time.sleep(0.2)
        if not HOOK.exists():
            atomic(HOOK, deploy_hook(domain), 0o755)
            undo.callback(HOOK.unlink)
        run("systemctl", "enable", "nginx")
        run("systemctl", "enable", "--now", "certbot.timer")
        remaining()
        if confirm:
            await_commit(digest)
        if commit_renewal:
            commit_renewal()
        undo.pop_all()
        return digest


def main(domain, action):
    global watch_input
    domain = domain.lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(domain) > 249 or not re.fullmatch(rf"(?:{label}\.)+[a-z]{{2,63}}", domain):
        raise CamoError("нужен DNS-домен ноды, не IP")
    confirm = action in ('publish-confirm', 'repair-confirm')
    if confirm:
        action = action.split('-')[0]
    if action not in ("check", "repair", "publish"):
        raise CamoError("неизвестное действие")
    trusted(SITE, True)
    if action == "check":
        validate_site(SITE)
        return check(domain)
    repair = action == 'repair'
    watch_input = confirm
    for sig in STOP_SIGNALS:
        signal.signal(sig, cancel)
    signal.signal(signal.SIGALRM, input_timeout)
    stream = read_archive(repair) if confirm else sys.stdin.buffer
    os.umask(0o022)
    SITE.parent.mkdir(parents=True, exist_ok=True)
    lock = os.open(SITE.parent, os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        trusted(SITE, True)
        existing = trusted(SITE / "index.html") and (SITE / "index.html").stat().st_size
        old = CONF.read_text() if trusted(CONF) else None
        stock = stock_site() if old is None else None
        if not stock:
            exclusive()
        if old is not None and old not in (config(domain, True), config(domain, False)):
            raise CamoError("конфликт: чужая конфигурация nginx или другой домен")
        if trusted(HOOK) and (HOOK.read_text() != deploy_hook(domain) or not os.access(HOOK, os.X_OK)):
            raise CamoError("конфликт: чужой deploy-hook")
        trusted(ACME / ".well-known/acme-challenge", True)
        if repair and existing:
            validate_site(SITE)
            return publish(domain, None, old, stock, repair, confirm)
        stage = Path(tempfile.mkdtemp(prefix=".xkit-camo-", dir=SITE.parent))
        original_stage = stage.stat().st_ino
        try:
            unpack(stream, stage)
            digest = publish(domain, stage, old, stock, repair, confirm)
        except BaseException:
            # Never remove a displaced original if compensation itself failed.
            if stage.exists() and stage.stat().st_ino == original_stage:
                shutil.rmtree(stage, ignore_errors=True)
            raise
        shutil.rmtree(stage, ignore_errors=True)
        return digest
    finally:
        os.close(lock)


if __name__ == "__main__":
    try:
        print("CAMO_READY", main(*sys.argv[1:]), flush=True)
    except CamoError as exc:
        sys.exit(str(exc))
    except BlockingIOError:
        sys.exit("уже идёт публикация сайта")
    except Exception:
        sys.exit("ошибка проверки или установки сайта на ноде")