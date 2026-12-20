"""python3 -I -c SCRIPT DOMAIN publish[-confirm]|repair[-confirm]|check [local-tls]."""
from contextlib import ExitStack
import ctypes
import fcntl
import gzip
import hashlib
from html.parser import HTMLParser
import http.client
import io
import json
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


TLS_PORT = 443
migration_prepare = None


def verify(domain, index):
    expected = index.read_bytes()
    if not expected:
        raise CamoError("пустой index.html")
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(domain, TLS_PORT, timeout=4, context=ctx)
    try:
        tcp = socket.create_connection(("127.0.0.1", TLS_PORT), 4)
        conn.sock = ctx.wrap_socket(tcp, server_hostname=domain)
        conn.request("GET", "/", headers={"Host": domain})
        reply = conn.getresponse()
        if reply.status != 200:
            raise CamoError("HTTPS: ожидался код 200")
        if reply.length not in (None, len(expected)) or reply.read(len(expected) + 1) != expected:
            raise CamoError("HTTPS: содержимое не совпадает с index.html")
    except ssl.SSLCertVerificationError:
        raise CamoError("HTTPS: недействительный сертификат домена")
    except (OSError, http.client.HTTPException):
        raise CamoError(f"HTTPS: нет ответа локального nginx на TCP {TLS_PORT}")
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


def fingerprint(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns


class LegacyPage(HTMLParser):
    def __init__(self, data):
        super().__init__()
        self.tags = {tag: [] for tag in ('body', 'a', 'form', 'script', 'meta', 'link')}
        self.head = []
        self.feed(data.decode('utf-8'))
        self.close()

    def handle_starttag(self, tag, attrs):
        if not self.tags['body']:
            self.head.append(tag)
        if tag in self.tags:
            if len(dict(attrs)) != len(attrs):
                raise ValueError('duplicate attribute')
            self.tags[tag].append(dict(attrs))

    def handle_endtag(self, tag):
        if not self.tags['body']:
            self.head.append('/' + tag)

    def matches(self, url, kind, brand, body):
        tags = self.tags
        meta = tags['meta']
        if self.head != ('html head meta meta meta title /title meta link link link '
                         'meta meta meta meta meta meta /head body').split():
            return False
        if meta != [{'charset': 'utf-8'}, {'name': 'referrer', 'content': 'no-referrer'},
                    {'name': 'viewport', 'content': 'width=device-width, initial-scale=1'},
                    {'name': 'description', 'content': meta[3]['content']},
                    {'property': 'og:type', 'content': 'website'},
                    {'property': 'og:site_name', 'content': brand},
                    {'property': 'og:title', 'content': meta[6]['content']},
                    {'property': 'og:description', 'content': meta[3]['content']},
                    {'property': 'og:url', 'content': url},
                    {'name': 'twitter:card', 'content': 'summary_large_image'}]:
            return False
        forms = [(f.get('id'), f.get('data-kind')) for f in tags['form']]
        return (tags['link'] == [{'rel': 'canonical', 'href': url},
                                 {'rel': 'icon', 'type': 'image/svg+xml', 'href': '/favicon.svg'},
                                 {'rel': 'stylesheet', 'href': '/assets/style.css'}]
                and tags['body'] == [{'class': body}]
                and tags['script'] == [{'src': '/assets/app.js', 'defer': None}]
                and {'/', '/pricing/', '/faq/', '/about/', '/login/', '/signup/', '/status/', '/terms/', '/privacy/'}
                <= {a.get('href') for a in tags['a']}
                and forms == ([('auth-form', kind)] if kind in ('login', 'signup') else []))


def generated_site(files, domain):
    # tools/camo_sitegen.py: one CSS namespace and brand across all sitegen pages.
    pages = {name + '/index.html': name for name in 'pricing faq about login signup status terms privacy'.split()}
    pages.update({'index.html': '', '404.html': '404'})
    required = set(pages) | {'assets/style.css', 'assets/app.js', 'favicon.svg', 'robots.txt',
                             'sitemap.xml', '.well-known/security.txt'}
    gallery = set(files) - required - {'meta.json'}
    if (not required <= files.keys() or not all(files.values()) or not 4 <= len(gallery) <= 6
            or gallery != {f'assets/gallery-{i}.svg' for i in range(len(gallery))}):
        return False
    try:
        # The master strips meta.json when sending an archive.
        if 'meta.json' in files:
            meta = json.loads(files['meta.json'])
            if (not isinstance(meta, dict) or meta.get('generator') != 'sitegen 1.0.0'
                    or meta.get('domain') != domain or meta.get('files') != sorted(required | gallery)):
                return False
        js = files['assets/app.js']
        if (b"document.getElementById('auth-form')" not in js or b"document.getElementById('form-alert')" not in js
                or b'Demo mode: credentials are not checked on this preview build.' not in js):
            return False
        home = LegacyPage(files['index.html'])
        body = home.tags['body'][0]['class']
        brand = home.tags['meta'][5]['content']
        if (not brand or not re.fullmatch('[a-z][_-][a-z][a-z0-9]{2,3}', body)
                or f'.{body}{{font-family:'.encode() not in files['assets/style.css']):
            return False
        for path, kind in pages.items():
            page = LegacyPage(files[path]) if kind else home
            url = f'https://{domain}/' + (kind + '/' if kind else '')
            if not page.matches(url, kind, brand, body):
                return False
        return True
    except (ValueError, KeyError, IndexError, TypeError, AssertionError):
        return False


def validate_site(root, legacy_domain=None):
    total = 0
    snapshot = {}
    files = {}
    if legacy_domain:
        if not trusted(root, True):
            raise CamoError('изменились файлы сайта')
        snapshot[root] = fingerprint(root.lstat())
    for n, file in enumerate(root.rglob("*")):
        st = file.lstat()
        directory = stat.S_ISDIR(st.st_mode)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise CamoError("небезопасные владелец или права сайта")
        static_path(file.relative_to(root), directory, st.st_mode)
        if legacy_domain:
            snapshot[file] = fingerprint(st)
        if not directory:
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise CamoError("ссылки и специальные файлы запрещены")
            total += st.st_size
            if total > MAX_SITE:
                raise CamoError("слишком большой сайт")
            with os.fdopen(os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
                if legacy_domain:
                    data = f.read(st.st_size + 1)
                    if len(data) != st.st_size or fingerprint(os.fstat(f.fileno())) != snapshot[file]:
                        raise CamoError('изменились файлы сайта')
                    snapshot[file] += (hashlib.sha256(data).digest(),)
                    files[str(file.relative_to(root))] = data
                else:
                    data = f.read(4)
                if data.startswith((b"#!", b"\x7fELF", b"MZ")):
                    raise CamoError("исполняемый файл запрещён")
        if n >= 4096:
            raise CamoError("слишком большой сайт")
    if legacy_domain and not generated_site(files, legacy_domain):
        raise CamoError('конфликт: найдены другие сайты или конфиги nginx')
    index = root / "index.html"
    if not index.is_file() or not index.stat().st_size:
        raise CamoError("нужен непустой index.html в корне сайта")
    return snapshot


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
    https = "443" if TLS_PORT == 443 else "127.0.0.1:8443"
    https6 = "listen [::]:443 ssl;" if v6 and TLS_PORT == 443 else ""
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
    listen {https} ssl;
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
    # Keep certonly --nginx and single-webroot mutually exclusive.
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
    if len(sections) < 2:
        return False
    paths, params = sections[:2]
    expected = {key: str(live / (key + '.pem')) for key in PEMS}
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}', paths.pop('version', '')):
        return False
    if paths != dict(expected, archive_dir=str(archive)):
        return False
    auth = params.pop('authenticator', '')
    installer = params.pop('installer', 'None')
    account = params.pop('account', None)
    if (params.pop('server', '') != 'https://acme-v02.api.letsencrypt.org/directory' or
            params.pop('autorenew', 'True') != 'True' or
            params.pop('key_type', 'rsa') not in ('ecdsa', 'rsa') or
            (account is not None and not re.fullmatch('[0-9a-f]{32}', account))):
        return False
    if auth == 'nginx' and account and installer in ('None', 'nginx') and len(sections) == 2 and not params:
        return auth
    if auth != 'webroot' or installer != 'None' or len(sections) != 3:
        return False
    root = params.pop('webroot_path', '')
    if (not params and root in (str(ACME) + ',', str(ACME) + '/,') and
            sections[2] in ({domain: str(ACME)}, {domain: str(ACME) + '/'})):
        return auth
    return False


def single_name(domain, data):
    # The renewal map is not evidence of the names certbot will replace.
    from cryptography import x509
    try:
        cert = x509.load_pem_x509_certificate(data)
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise CamoError('конфликт: некорректный сертификат или отсутствует SAN')
    if list(names) != [x509.DNSName(domain)]:
        raise CamoError('конфликт: сертификат не только для домена ноды')


def verify_nginx_lineage(domain, live):
    for kind in ('pre', 'post', 'deploy'):
        hooks = LE / 'renewal-hooks' / kind
        if trusted(hooks, True) and any(p != HOOK for p in hooks.iterdir()):
            raise CamoError('конфликт: другие настройки продления сертификата')
    cert, chain, fullchain, key = (live / (name + '.pem') for name in PEMS)
    if key.stat().st_mode & 0o077 or fullchain.read_bytes() != cert.read_bytes() + chain.read_bytes():
        raise CamoError('конфликт: права ключа или состав цепочки сертификата nginx')
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(fullchain, key, password=b'')
        run('openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname', domain,
            '-untrusted', str(chain), str(cert))
    except (OSError, CamoError):
        raise CamoError('не подтверждены ключ и действующий сертификат nginx для домена')


def lineage(domain):
    # ConfigArgParse reads its default files even with --config /dev/null.
    allowed = {'max-log-backups': '0', 'preconfigured-renewal': 'True'}
    for cli in (LE / 'cli.ini', Path.home() / '.config/letsencrypt/cli.ini'):
        if trusted(cli):
            for line in cli.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                key, sep, value = line.partition('=')
                if not sep or allowed.pop(key.strip(), None) != value.strip():
                    raise CamoError('конфликт: нестандартные настройки certbot')
        allowed.pop('preconfigured-renewal', None)  # Only Ubuntu's system cli.ini.
    renewal = LE / "renewal" / (domain + ".conf")
    if trusted(renewal.parent, True) and any(p.stem[len(domain)+1:].isdigit()
                                            for p in renewal.parent.glob(domain + '-*.conf')):
        raise CamoError('конфликт: несколько сертификатов одного домена')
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
    auth = renewal_settings(renewal.read_text(), domain, live, archive)
    if not auth:
        raise CamoError("конфликт: другие настройки продления сертификата")
    # Certbot can automatically promote a previous symlink or an archived
    # version. Do not rely on just the leaf nginx currently sees.
    if has_live:
        allowed = {key + '.pem' for key in PEMS} | {'README'}
        if any(p.name not in allowed for p in live.iterdir()):
            raise CamoError('конфликт: неизвестные файлы сертификата')
        trusted(live / 'README')
    latest = 0
    if has_archive:
        for path in archive.iterdir():
            match = re.fullmatch(r'(cert|chain|privkey|fullchain)([1-9][0-9]*)\.pem', path.name)
            if not match or not trusted(path):
                raise CamoError('конфликт: посторонний файл в архиве сертификата')
            latest = max(latest, int(match[2]))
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
    if auth == 'nginx':
        if missing or renewal == pending:
            raise CamoError('конфликт: неполный или отложенный сертификат nginx')
        if versions != {str(latest)}:
            raise CamoError('конфликт: разные версии файлов сертификата')
        verify_nginx_lineage(domain, live)
        return 'nginx'
    if renewal == pending:
        if missing:
            raise CamoError('конфликт: неполный отложенный сертификат')
        return 'pending'
    return 'broken' if missing else 'complete'


def move_renewal(src, dst):
    # RENAME_NOREPLACE: another writer may have claimed the name during verification.
    if ctypes.CDLL(None).renameat2(-100, os.fsencode(src), -100, os.fsencode(dst), 1):
        raise CamoError('не удалось безопасно переместить настройки продления')


def issue(domain, recovering, expected):
    state = lineage(domain)
    if state != expected:
        raise CamoError('изменились настройки продления сертификата')
    if state == 'nginx':
        return  # Never pass an nginx lineage to certonly --webroot, even when due.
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
            def move_checked(src, dst):
                if (not trusted(src) or not os.path.samestat(saved, src.lstat())
                        or src.read_bytes() != data):
                    raise CamoError('изменились настройки продления сертификата')
                move_renewal(src, dst)
            def commit_renewal(undo):
                move_checked(pending, renewal)
                undo.callback(move_checked, renewal, pending)
            return commit_renewal


# Preparation only; local migration, the vote and rollback have separate budgets.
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
        if args[0] == 'apt-get' or args[:2] == ('certbot', 'certonly'):
            long_command(args, timeout, env)
            return ''
        p = subprocess.run(args, check=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        return p.stdout.decode(errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        if args[:2] == ('certbot', 'plugins'):
            raise CamoError('не удалось проверить плагин nginx для certbot')
        if args[0] == "certbot":
            raise CamoError("certbot: проверьте DNS A/AAAA и доступность TCP 80")
        raise CamoError("ошибка: " + " ".join(args[:2]))


def process_sockets(proc):
    sockets = set()
    for fd in (proc / 'fd').iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:  # A client disconnected during the scan.
            continue
    return sockets


def xray_sockets():
    # Match the live unit, the provisioned executable and the actual listener.
    try:
        state = run('systemctl', 'show', '-p', 'MainPID,ActiveState', 'xray.service')
        props = dict(line.split('=', 1) for line in state.splitlines())
        pid = props.get('MainPID', '')
        binary = Path('/usr/local/bin/xray')
        proc = Path('/proc') / pid
        if (props.get('ActiveState') == 'active' and pid.isdecimal() and int(pid) > 0
                and trusted(binary) and binary.samefile(proc / 'exe')):
            return process_sockets(proc)
    except (CamoError, OSError, ValueError):
        pass
    raise CamoError('конфликт: TCP 443 занят другой службой')


def nginx_owner(managed, require_xray=False):
    pid = "0"
    nginx = shutil.which('nginx')
    if nginx:
        pid = run("systemctl", "show", "-p", "MainPID", "--value", "nginx.service")
    if not pid.isdecimal():
        raise CamoError("не удалось определить владельца nginx")
    active = int(pid) > 0
    sockets = set()
    if active:
        proc = Path("/proc") / pid
        if not managed or not nginx or not (proc / 'exe').samefile(nginx):
            raise CamoError("конфликт: работает чужой nginx")
        sockets = process_sockets(proc)
    ports = set()
    xray = None
    for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        if table.name == "tcp6" and not table.exists():
            continue
        for row in table.read_text().splitlines()[1:]:
            fields = row.split()
            if fields[3] != "0A":
                continue
            address, port = fields[1].split(':')
            port = int(port, 16)
            inode = 'socket:[' + fields[9] + ']'
            if port == 443 and TLS_PORT == 8443:
                if xray is None:
                    xray = xray_sockets()
                if inode not in xray or inode in sockets:
                    raise CamoError('конфликт: TCP 443 занят другой службой')
            elif port in (80, TLS_PORT):
                if inode not in sockets:
                    raise CamoError(f"конфликт: TCP {port} занят другой службой")
                if port == 8443 and (table.name != 'tcp' or
                        int(address, 16).to_bytes(4, sys.byteorder) != socket.inet_aton('127.0.0.1')):
                    raise CamoError('конфликт: нестандартные порты nginx')
                ports.add(port)
            elif inode in sockets and (TLS_PORT == 8443 or port == 8443):
                raise CamoError('конфликт: нестандартные порты nginx')
    if require_xray and xray is None:
        raise CamoError('не подтверждён штатный запуск Xray ноды')
    return active, ports


def exclusive(stock=None):
    if ((trusted(ENABLED, True) and any(f != stock for f in ENABLED.iterdir())) or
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


def move_nginx(src, dst):
    if ctypes.CDLL(None).renameat2(-100, os.fsencode(src), -100, os.fsencode(dst), 1):
        raise CamoError('изменилось состояние nginx: ' + str(src))


def remove_checked(path, expected, content):
    # Pin the inode, but decide ownership on the object actually moved, not the public name.
    with ExitStack() as cleanup:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
        cleanup.callback(os.close, fd)
        if fingerprint(os.fstat(fd)) != expected:
            raise CamoError('изменилось состояние nginx')
        private = Path(tempfile.mkdtemp(prefix='.xkit-camo-', dir=path.parent))
        saved = private / path.name
        try:
            move_nginx(path, saved)
            try:
                st = saved.lstat()
                # rename changes ctime; retain every other field and verify the bytes or link text.
                if (st.st_nlink != 1 or fingerprint(st)[:-1] != expected[:-1] or
                        (os.readlink(saved) if stat.S_ISLNK(st.st_mode) else saved.read_bytes()) != content):
                    raise CamoError('изменилось состояние nginx')
                saved.unlink()
            except BaseException:
                move_nginx(saved, path)  # On collision leave both writers' files intact.
                raise
        finally:
            if not os.path.lexists(saved):
                private.rmdir()


def atomic(file, data, mode=0o644, undo=None):
    with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as tmp:
        try:
            tmp.write(data.encode())
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            if undo is None:
                os.replace(tmp.name, file)
                return
            # Adoption creates only absent files and never compensates another writer.
            move_nginx(tmp.name, file)
            created = fingerprint(os.fstat(tmp.fileno()))
            def remove_ours():
                if trusted(file) and fingerprint(file.lstat()) == created:
                    remove_checked(file, created, data.encode())
            undo.callback(remove_ours)
            return created
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def audit(data, source=CONF):
    dump = run("nginx", "-T")
    own = f"# configuration file {source}:\n" + data.rstrip()
    other = re.sub(r"#.*", "", dump.replace(own, "", 1))
    if own not in dump or re.search(r"\bserver\s*\{|\blisten\s", other):
        raise CamoError("конфликт: nginx не подключает только наш сайт")


def activate(data, active, undo=None):
    created = atomic(CONF, data, undo=undo)
    run("nginx", "-t")
    audit(data)
    run("systemctl", "reload" if active else "start", "nginx")
    return created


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
    _, ports = nginx_owner(True)
    if TLS_PORT not in ports:
        raise CamoError(f"nginx не слушает TCP {TLS_PORT}")
    if TLS_PORT == 8443:
        exclusive()
        if 80 not in ports:
            raise CamoError('конфликт: нестандартные порты nginx')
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
    signal.alarm(120 if TLS_PORT == 8443 else 15)
    try:
        print('CAMO_VERIFY', digest, flush=True)
        if sys.stdin.buffer.readline(8) != b'commit\n':
            raise CamoError('мастер не подтвердил публикацию')
    finally:
        signal.alarm(0)
        for sig in STOP_SIGNALS:
            signal.signal(sig, cancel)


def legacy_inputs(domain):
    # Validation alone would accept a different, equally valid lineage or stock file.
    links = [LE / 'live' / domain / (name + '.pem') for name in PEMS]
    files = [LE / 'renewal' / (domain + '.conf'), Path('/etc/nginx/sites-available/default'),
             Path('/etc/nginx/nginx.conf'), *links]
    root = Path('/var/www/html')
    if trusted(root, True):
        files.append(root)
        if trusted(root / 'index.nginx-debian.html'):
            files.append(root / 'index.nginx-debian.html')
    return [fingerprint(p.lstat()) for p in files] + [fingerprint(p.stat()) for p in links]


def publish(domain, stage, old, stock, repair, confirm, legacy=None):
    global deadline
    reuse = legacy is not None
    if stock:
        default_id = fingerprint(stock.lstat())
        original = os.readlink(stock)
    if reuse:
        exclusive(stock)
        if not trusted(Path('/etc/nginx/nginx.conf')):
            raise CamoError('изменилось состояние nginx')
        active, ports = nginx_owner(True, require_xray=True)
    else:
        active, ports = nginx_owner(bool(old) or bool(stock))
    state = lineage(domain)
    if reuse:
        if not active or state != 'nginx':
            raise CamoError('конфликт: найдены другие сайты или конфиги nginx')
        inputs = legacy_inputs(domain)
        managed = {}
        if trusted(HOOK):
            managed[HOOK] = fingerprint(HOOK.lstat())
            if HOOK.read_text() != deploy_hook(domain) or not os.access(HOOK, os.X_OK):
                raise CamoError('конфликт: чужой deploy-hook')

        def unchanged():
            if any(not trusted(p) or fingerprint(p.lstat()) != saved for p, saved in managed.items()):
                raise CamoError('изменилось состояние nginx')
            if legacy_inputs(domain) != inputs or validate_site(SITE, domain) != legacy:
                raise CamoError('изменились файлы сайта')
    if state == 'nginx':
        plugins = run('certbot', 'plugins', '--authenticators', '--init', '--non-interactive')
        if not re.search(r'(?m)^\s*\*\s+nginx\s*$', plugins):
            raise CamoError('не найден плагин nginx для продления сертификата certbot')
    recovering = repair and active and ports == {80, TLS_PORT} and old == config(domain, True) and state in ('absent', 'broken')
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
            with socket.create_connection(('127.0.0.1', TLS_PORT), 4) as tcp:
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
            if reuse:
                exclusive(stock)
                if stock_site() != stock or os.path.lexists(CONF):
                    raise CamoError('изменилось состояние nginx')
                unchanged()
            remove_checked(stock, default_id, original)
            def put_back():
                stock.symlink_to(original)
                if active:
                    run('nginx', '-t', cleanup=True)
                    run('systemctl', 'reload', 'nginx', cleanup=True)
            undo.callback(put_back)
        exclusive()
        commit_renewal = None
        if reuse:
            # A verified nginx lineage needs neither webroot issuance nor an HTTP-only reload.
            managed[CONF] = activate(config(domain, True), True, undo)
        else:
            install()
            CONF.parent.mkdir(parents=True, exist_ok=True)
            ACME.mkdir(exist_ok=True)
            if stock or not active or 80 not in ports:
                undo.callback(restore, old, active and not stock)
                activate(config(domain, False), active)
            wait_webroot(domain)
            commit_renewal = issue(domain, recovering, state)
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
        HOOK.parent.mkdir(parents=True, exist_ok=True)
        if reuse and HOOK not in managed:
            managed[HOOK] = atomic(HOOK, deploy_hook(domain), 0o755, undo)
        elif not reuse and not HOOK.exists():
            atomic(HOOK, deploy_hook(domain), 0o755)
            undo.callback(HOOK.unlink)
        run("systemctl", "enable", "nginx")
        run("systemctl", "enable", "--now", "certbot.timer")
        remaining()
        migrating = confirm and TLS_PORT == 8443 and migration_prepare is not None
        if confirm:
            try:
                if migrating:
                    deadline = time.monotonic() + 120
                    if reuse:
                        unchanged()
                    commit_reality = migration_prepare(domain, undo)
                    remaining()
                await_commit(digest)
            finally:
                if TLS_PORT == 8443:
                    deadline = time.monotonic() + 60
            # The tunnel and the listening sockets can change during the vote.
            if reuse:
                unchanged()
                audit(config(domain, True))
            if TLS_PORT == 8443 and check(domain) != digest:
                raise CamoError('HTTPS: содержимое не совпадает с index.html')
        if state == 'nginx' and lineage(domain) != state:
            raise CamoError('изменились настройки продления сертификата')
        if commit_renewal:
            commit_renewal(undo)
        if migrating:
            if reuse:
                nginx_owner(True, require_xray=True)
                unchanged()
            commit_reality()
        undo.pop_all()
        return digest


def lock_directory(locks, directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    locks.callback(os.close, fd)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def main(domain, action, mode=None):
    global watch_input, TLS_PORT
    domain = domain.lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(domain) > 249 or not re.fullmatch(rf"(?:{label}\.)+[a-z]{{2,63}}", domain):
        raise CamoError("нужен DNS-домен ноды, не IP")
    confirm = action in ('publish-confirm', 'repair-confirm')
    if mode is not None and (mode != 'local-tls' or not (confirm or action == 'check')):
        raise CamoError('неизвестное действие')
    TLS_PORT = 8443 if mode == 'local-tls' else 443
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
    with ExitStack() as locks:
        if migration_prepare is not None:
            lock_migration(locks)
        SITE.parent.mkdir(parents=True, exist_ok=True)
        lock_directory(locks, SITE.parent)
        trusted(SITE, True)
        existing = trusted(SITE / "index.html") and (SITE / "index.html").stat().st_size
        old = CONF.read_text() if trusted(CONF) else None
        legacy = None
        if TLS_PORT == 8443 and old is None and (existing or (SITE.exists() and any(SITE.iterdir()))):
            if not (repair and confirm and callable(migration_prepare) and existing):
                raise CamoError('конфликт: найдены другие сайты или конфиги nginx')
            legacy = validate_site(SITE, domain)
        stock = stock_site() if old is None else None
        if legacy is not None and not stock:
            raise CamoError('конфликт: найдены другие сайты или конфиги nginx')
        if not stock:
            exclusive()
        if old is not None and old not in (config(domain, True), config(domain, False)):
            raise CamoError("конфликт: чужая конфигурация nginx или другой домен")
        if legacy is None and trusted(HOOK) and (HOOK.read_text() != deploy_hook(domain) or not os.access(HOOK, os.X_OK)):
            raise CamoError("конфликт: чужой deploy-hook")
        trusted(ACME / ".well-known/acme-challenge", True)
        if repair and existing:
            if legacy is None:
                validate_site(SITE)
            return publish(domain, None, old, stock, repair, confirm, legacy)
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


if __name__ == "__main__":
    try:
        print("CAMO_READY", main(*sys.argv[1:]), flush=True)
    except CamoError as exc:
        sys.exit('CAMO_ERROR ' + str(exc))
    except BlockingIOError:
        sys.exit("CAMO_ERROR уже идёт публикация сайта")
    except Exception:
        sys.exit("ошибка проверки или установки сайта на ноде")