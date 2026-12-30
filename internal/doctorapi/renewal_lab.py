"""Namespace fixtures run by TestRenewalNamespace, not a standalone test runner."""
import os
from pathlib import Path
import subprocess
import sys

if Path.cwd() != Path('/run') or os.environ.get('PATH') != '/run/bin' or not __debug__:
    raise SystemExit('Use TestRenewalNamespace')
worker = sys.argv[1]
domain = 'panel.example.org'
le = Path('/etc/letsencrypt')
live = le / 'live' / domain
archive = le / 'archive' / domain
conf = le / 'renewal' / (domain + '.conf')
web = Path('/var/www/xkit-acme')
hooks = le / 'renewal-hooks'
for directory in (live, archive, conf.parent, hooks / 'deploy'):
    directory.mkdir(parents=True)


def executable(name, text):
    p = Path('bin') / name
    p.write_text('#!/bin/sh\n' + text)
    p.chmod(0o755)


executable('systemctl', '''
case "$*" in
 'show -p NextElapseUSecRealtime --value certbot.timer') echo 'Fri 2099-12-25 03:01:14 UTC';;
 'is-enabled certbot.timer')
   if [ -e /run/concurrent ] && [ -f /etc/letsencrypt/renewal-hooks/deploy/xkit-panel-nginx ]; then
      echo 'pre_hook = sensitive' >> /etc/letsencrypt/renewal/panel.example.org.conf
   fi
   echo enabled;;
 'is-active certbot.timer') if [ -e /run/inactive ]; then echo inactive; exit 3; fi; echo active;;
 *) echo "$*" >> /run/actions; exit 1;;
esac
''')
executable('certbot', 'echo "$*" >> /run/actions; exit 1\n')
paths = ['version = 4.0.0', 'archive_dir = ' + str(archive)]
for name in ('cert', 'chain', 'privkey', 'fullchain'):
    path = live / (name + '.pem')
    path.symlink_to('../../archive/' + domain + '/' + name + '1.pem')
    paths.append(name + ' = ' + str(path))
base = '\n'.join(paths) + '''
[renewalparams]
account = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
installer = None
server = https://acme-v02.api.letsencrypt.org/directory
key_type = ecdsa
authenticator = '''
standalone = base + 'standalone\n'
webroot = base + 'webroot\nwebroot_path = /var/www/xkit-acme,\n[[webroot_map]]\n' + domain + ' = /var/www/xkit-acme\n'


def confirmed_run(cmd, body):
    import select
    cmd = [*cmd[:-2], 'prepare', cmd[-1]]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as p:
        p.stdin.write(body + '\n')
        p.stdin.flush()
        if not select.select([p.stdout], [], [], 22)[0]:
            p.kill()
            raise AssertionError('no prepare response')
        first = p.stdout.readline()
        if first.startswith('prepared:'):
            _, tx, status, _ = first.split(':', 3)
            assert status == 'ok' and len(tx) == 32
            p.stdin.write('commit:' + tx + '\n')
            p.stdin.flush()
            first = ''
        out, err = p.communicate(timeout=22)
        return subprocess.CompletedProcess(cmd, p.returncode, first + out, err)


def run(action='inspect', status='warn', parts=(), stamp=''):
    cmd = ['/usr/bin/python3', '-IB', '-c', worker, action, domain]
    body = json.dumps(dict(old=site, new=site, stamp=stamp)) if action in ('plan', 'migrate') else ''
    result = confirmed_run(cmd, body) if action == 'migrate' else subprocess.run(cmd, input=body, capture_output=True, text=True, timeout=12)
    line = result.stdout.strip()
    assert line.startswith(status + ':') and result.returncode == (status == 'error'), (action, status, line, result.returncode)
    assert all(p in line for p in parts), (parts, line)
    assert 'sensitive' not in line and not result.stderr
    return line.partition(':')[2]


# The command double also needs isolated package metadata, even on a host
# without Certbot. The offline integration test uses the real distribution.
def package(version='4.0.0', plugins=('webroot',)):
    return f"""
import sys
from importlib import metadata
sys.modules['certbot'] = None
metadata.version = lambda name: {version!r}
metadata.entry_points = lambda group: [
    metadata.EntryPoint(name, 'certbot._internal.plugins.webroot:Authenticator', group)
    for name in {plugins!r} if group == 'certbot.plugins']
""" + sys.argv[1]


import json
import ssl

worker = package()
run(status='unknown', parts=['Certbot'])
conf.write_text(standalone)
run(parts=['standalone', 'nginx', '80', 'hook'])
conf.write_text(webroot)
Path('inactive').touch()
run(parts=['webroot', 'hook', 'timer'])
assert not web.exists() and not Path('actions').exists()
Path('inactive').unlink()
conf.write_text(standalone + 'pre_hook = sensitive\n')
run(parts=['пользовательск'])
conf.write_text(standalone.replace('standalone', 'dns-secret'))
run(parts=['пользовательск'])
assert not Path('actions').exists()
# Real short-lived test CA, single-name and multi-name SAN certificates.
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec

now = datetime.now(timezone.utc)
ca, key = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'lab')])


def issue(private, *names, cn=None):
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn or names[0])]) if names else issuer
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
               .public_key(private.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(hours=2))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False)
               .add_extension(x509.KeyUsage(True, False, False, False, False, not names, not names, False, False), True)
               .add_extension(x509.BasicConstraints(ca=not names, path_length=None), True))
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
    return builder.sign(ca, hashes.SHA256()).public_bytes(ser.Encoding.PEM)


chain = issue(ca)
leaf = issue(key, domain)
Path('ca.pem').write_bytes(chain)
(live / 'privkey.pem').write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
(live / 'privkey.pem').chmod(0o600)
(live / 'chain.pem').write_bytes(chain)


def set_leaf(cert):
    (live / 'cert.pem').write_bytes(cert)
    (live / 'fullchain.pem').write_bytes(cert + chain)


set_leaf(leaf)
conf.write_text(standalone)
Path('new').write_text(webroot)
actions = Path('actions')
executable('certbot', """
echo "$*" >> /run/actions
echo sensitive >&2
if [ "$1" = reconfigure ]; then
 /bin/cp /run/new /etc/letsencrypt/renewal/panel.example.org.conf.new
 /bin/mv /etc/letsencrypt/renewal/panel.example.org.conf.new /etc/letsencrypt/renewal/panel.example.org.conf
fi
if [ -e /run/interrupt ]; then
 kill -TERM "$PPID"
 exec /bin/sleep 20
fi
[ ! -e /run/fail ]
""")
requests = []
mode = 'ok'

# The vhost is unchanged here. Exercise the real health gates on loopback.
site = 'server { listen 80; server_name panel.example.org; }\n'
vhost = Path('/etc/nginx/conf.d/xkit-panel.conf')
vhost.parent.mkdir(parents=True)
vhost.write_text(site)
executable('nginx', '''
case "$1" in
 -t) exit 0;;
 -T) echo '# configuration file /etc/nginx/conf.d/xkit-panel.conf:'; /bin/cat /etc/nginx/conf.d/xkit-panel.conf; echo;;
 *) exit 1;;
esac
''')
index = Path('/var/www/camo/index.html')
index.parent.mkdir(parents=True)
index.write_bytes(b'known-site')
trust = Path('/etc/ssl/certs/ca-certificates.crt')
trust.parent.mkdir(parents=True)
trust.write_bytes(chain)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(live / 'fullchain.pem', live / 'privkey.pem')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        port = self.connection.getsockname()[1]
        if port != 80:
            panel = port == 8080
            assert self.path == ('/api/health' if panel else '/')
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(dict(panel='ok', domain=domain)).encode() if panel else index.read_bytes())
            return
        requests.append(self.path)
        assert self.headers['Host'] == domain and self.path.startswith('/.well-known/acme-challenge/')
        body = (web / self.path[1:]).read_bytes()
        assert len(body) >= 32
        self.send_response(302 if mode == 'redirect' else 200)
        self.send_header('Location', '/wrong')
        self.end_headers()
        self.wfile.write(body + (b'!' if mode == 'wrong' else b''))


for port in (80, 8080, 8081, 8443, 443):
    server = HTTPServer(('127.0.0.1', port), Handler)
    if port in (8443, 443):
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
hook = hooks / 'deploy/xkit-panel-nginx'
pending = Path('/var/lib/xkit-tls/pending.json')
pending.parent.mkdir(parents=True, mode=0o700)


def preview():
    stamp, flags = run('plan', status='ok').split(':')
    assert len(stamp) == 64 and len(flags) == 5
    return stamp


def migrate(status='error', parts=()):
    run('migrate', status=status, parts=parts, stamp=preview())
    assert not pending.exists()


first = preview()
# Retired commands must be rejected at dispatch, even with an unfinished job.
unknown = run('unsupported', status='error')
for interrupted in (True, False):
    if interrupted:
        pending.write_text('sensitive')
        pending.chmod(0o600)
        run(parts=['прервана'])
        run('plan', status='error', parts=['прервана'])
        run('migrate', status='error', parts=['прервана'], stamp=first)
    for action in ('configure', 'configure:' + first, 'offer'):
        assert run(action, status='error') == unknown, action
        assert not actions.exists() and not web.exists() and not requests and not hook.exists()
        assert conf.read_text() == standalone and pending.exists() == interrupted
    if interrupted:
        assert pending.read_text() == 'sensitive'
        pending.unlink()
    assert not any(pending.parent.iterdir())

assert preview() == first and not actions.exists() and not web.exists() and not requests
# Legacy certonly --nginx can persist nginx as installer or omit it.
nginx = standalone.replace('standalone', 'nginx').replace('installer = None', 'installer = nginx')
# Reject mixtures before creating the challenge directory or running Certbot.
def refused(reason):
    previous = conf.read_bytes()
    run(parts=[reason])
    run('plan', status='error', parts=[reason])
    assert conf.read_bytes() == previous and not actions.exists() and not web.exists() and not requests


# Compatibility checks must use package metadata only, never import Certbot.
for source, version in ((nginx, '2.2.0'), (standalone, '2.2.0'), (webroot, '1.0.0'),
                        (nginx, '4.0.0rc1'), (nginx, '99.0.0')):
    conf.write_text(source.replace('4.0.0', '1.20.0'))
    worker = package(version)
    refused('версия Certbot')
for source in (standalone, nginx, webroot):
    conf.write_text(source.replace('4.0.0', '1.20.0'))
    worker = package('2.0.0' if source == webroot else '2.3.0')
    preview()
conf.write_text(nginx)
worker = package('2.9.0')
refused('версия файла')
for plugins in ((), ('webroot', 'none'), ('webroot', 'webroot')):
    worker = package(plugins=plugins)
    refused('плагины')
worker = package()
Path('bin/certbot').rename('disabled')
refused('Certbot')
Path('disabled').rename('bin/certbot')
for suspect in (standalone, webroot, nginx.replace('installer = nginx', 'installer = sensitive')):
    conf.write_text(suspect.replace('installer = None', 'installer = nginx'))
    refused('authenticator/installer')
for extra in ('pre_hook', 'post_hook', 'renew_hook', 'deploy_hook', 'nginx_server_root', 'webroot_path'):
    conf.write_text(nginx + extra + ' = sensitive\n')
    refused('hook' if extra.endswith('_hook') else 'пользовательск')
for old, new, reason in [('4.0.0', '99.0.0', 'версия'), ('4.0.0', '4.0rc1', 'версия'),
                         ('/live/', '/other/', 'пути'), ('acme-v02', 'acme-staging-v02', 'сервер'),
                         ('a' * 32, 'sensitive', 'аккаунт')]:
    conf.write_text(nginx.replace(old, new))
    refused(reason)
conf.write_text(nginx + '[[webroot_map]]\n')
refused('webroot')
conf.write_text(nginx)
set_leaf(issue(key, domain, 'other.example.org'))
refused('SAN')
set_leaf(leaf)
for installer in ('installer = nginx\n', 'installer = None\n', ''):
    conf.write_text(nginx.replace('installer = nginx\n', installer))
    run(parts=['плагин nginx', 'webroot XKIT'])
    preview()
assert not actions.exists() and not web.exists() and not requests
common = ' --non-interactive --no-directory-hooks -q'
reconfigure = 'reconfigure --cert-name panel.example.org --webroot -w /var/www/xkit-acme'
renew = 'renew --cert-name panel.example.org --dry-run --no-random-sleep-on-renew'
for source, args in ((nginx, reconfigure + ' --installer none'), (standalone, reconfigure), (webroot, renew)):
    conf.write_text(source)
    migrate(status='ok')
    assert actions.read_text().splitlines() == [args + common]
    assert conf.read_text() == webroot and hook.stat().st_mode & 0o100
    assert len(set(requests)) == 2 and not any((web / '.well-known/acme-challenge').iterdir())
    run(status='ok', parts=['webroot', 'hook', 'timer', 'не проверялось'])
    assert run('plan', status='ok').endswith(':00000')
    actions.unlink()
    requests.clear()
    if source != webroot:
        hook.unlink()
for legacy in (standalone, nginx):
    conf.write_text(legacy)
    run(parts=['deploy hook', 'webroot'])
    run('plan', status='error', parts=['deploy hook', 'webroot'])
    assert not actions.exists() and not requests
conf.write_text(webroot)
assert 'stop' not in hook.read_text()
assert 'nginx -t && /usr/bin/systemctl reload nginx' in hook.read_text()
# Inspect and plan check names without a challenge, private key or Certbot.
keyfile = archive / 'privkey1.pem'
private = keyfile.read_bytes()
keyfile.write_bytes(b'not a key')
for cert in (issue(key, 'other.example.org'), issue(key, domain, 'other.example.org'),
             issue(key, domain, cn='other.example.org')):
    set_leaf(cert)
    run(parts=['SAN'])
    run('plan', status='error', parts=['SAN'])
set_leaf(leaf)
(live / 'fullchain.pem').write_bytes(issue(key, 'other.example.org') + chain)
run(parts=['SAN'])
set_leaf(leaf)
alias = conf.with_name('another-name.conf')
alias.write_text(standalone.replace(domain, alias.stem))
other_link = live.parent / alias.stem / 'cert.pem'
other_cert = archive.parent / alias.stem / 'cert1.pem'
for path in (other_link, other_cert):
    path.parent.mkdir()
other_link.symlink_to(os.path.relpath(other_cert, other_link.parent))
for cert in (issue(key, alias.stem, domain), issue(key, alias.stem, cn=domain)):
    other_cert.write_bytes(cert)
    run(parts=['дубли'])
other_cert.write_bytes(issue(key, alias.stem))
run(status='ok')
preview()
assert not actions.exists() and not requests and conf.read_text() == webroot
assert keyfile.read_bytes() == b'not a key' and not (conf.parent / '.xkit-panel-backup').exists()
keyfile.write_bytes(private)
for path in (alias, other_link, other_cert):
    path.unlink()
# A missing live file must not get a green Doctor result.
link = live / 'cert.pem'
target = os.readlink(link)
link.unlink()
run(parts=['Certbot'])
link.symlink_to(target)
original_hook = hook.read_text()
hook.unlink()
backup = conf.parent / '.xkit-panel-backup'
certbot_script = Path('bin/certbot').read_text()
# A dry-run can only corrupt its private copy, even on a successful exit.
for status in (0, 1):
    executable('certbot', f'''
echo "$*" >> /run/actions
echo 'pre_hook = sensitive' >> {conf}
exit {status}
''')
    migrate()
    assert actions.read_text().startswith('renew ') and not hook.exists()
    assert conf.read_text() == webroot and not backup.exists()
    actions.unlink()
# A worker signalled by a lost SSH session must reap the separate session
# leader before returning to the lock holder.
for sig in ('HUP', 'TERM', 'INT'):
    executable('certbot', f'''
echo $$ > /run/certbot-pid
kill -{sig} "$PPID"
exec /bin/sleep 20
''')
    migrate(parts=['staging'])
    pid = int(Path('certbot-pid').read_text())
    assert pid > 1 and not Path('/proc', str(pid)).exists()
    Path('certbot-pid').unlink()
    assert conf.read_text() == webroot and not backup.exists() and not hook.exists()
Path('bin/certbot').write_text(certbot_script)
conf.write_text(standalone)
for mode in ('redirect', 'wrong'):
    requests.clear()
    migrate(parts=['nginx'])
    assert requests
    assert not actions.exists() and not any((web / '.well-known/acme-challenge').iterdir())
mode = 'ok'
# Never publish broken, failed or interrupted staging output.
for bad in (standalone, standalone.replace('standalone', 'dns-secret'), webroot + 'pre_hook = sensitive\n', webroot):
    Path('new').write_text(bad)
    if bad == webroot:
        Path('fail').touch()
    migrate()
    assert actions.exists() and conf.read_text() == standalone and not hook.exists()
    actions.unlink()
Path('fail').unlink()
Path('interrupt').touch()
migrate(parts=['staging'])
assert actions.exists() and conf.read_text() == standalone and not hook.exists()
actions.unlink()
Path('interrupt').unlink()
requests.clear()


def blocked():
    run('plan', status='error')
    assert not actions.exists() and not requests


# Activating an inactive timer requires proof of unit ownership, absent here.
Path('inactive').touch()
run('plan', status='error', parts=['расписание'])
assert actions.read_text().splitlines() == ['show --all -p LoadState,FragmentPath,DropInPaths,NeedDaemonReload certbot.timer']
actions.unlink()
Path('inactive').unlink()
for path in (hook, hooks / 'deploy/other', le / 'cli.ini', Path('/root/.config/letsencrypt/cli.ini'),
             conf.with_name(domain + '-0001.conf'), Path(str(conf) + '.new')):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('pre-hook = sensitive')
    blocked()
    assert path.read_text() == 'pre-hook = sensitive'
    path.unlink()
for suspect in [standalone + 'post_hook = sensitive\n', standalone + 'authenticator = standalone\n',
                standalone.replace('archive/', 'live/'), standalone.replace('acme-v02', 'acme-staging-v02'),
                webroot.replace('/var/www/', '/var/'), webroot + 'other.example.org = /var/www/xkit-acme\n']:
    conf.write_text(suspect)
    blocked()
conf.write_text(standalone)
for path in [conf, web, archive, live / 'privkey.pem']:
    saved = path.stat().st_mode
    path.chmod(0o777)
    blocked()
    path.chmod(saved)
# Only execution verifies the chain, key and system trust store.
conf.write_text(standalone.replace('key_type = ecdsa', 'key_type = rsa'))
migrate(parts=['цепочка'])
conf.write_text(standalone)
set_leaf(issue(ca, domain))
migrate(parts=['цепочка'])
set_leaf(leaf)
Path('ca.pem').rename('untrusted')
migrate(parts=['цепочка'])
Path('untrusted').rename('ca.pem')
link.unlink()
link.symlink_to('./' + target)
blocked()
link.unlink()
link.symlink_to(target)
(archive / 'chain2.pem').write_bytes(chain)
blocked()
(archive / 'chain2.pem').unlink()
(alias := conf.with_name('another-name.conf')).write_text(standalone)
blocked()
alias.unlink()
(live / 'fullchain.pem').write_bytes(leaf + chain + b'sensitive')
(live / 'chain.pem').write_bytes(chain + b'sensitive')
migrate(parts=['цепочка'])
assert not actions.exists() and not requests
(live / 'chain.pem').write_bytes(chain)
set_leaf(leaf)
# A stale backup signals interruption. No retry before an operator examines it.
backup.write_text('sensitive')
run(parts=['резерв'])
blocked()
assert backup.read_text() == 'sensitive'
backup.unlink()
# Confirm after timer probing too. Never roll over a later administrator edit.
Path('concurrent').touch()
run('migrate', stamp=preview(), status='error', parts=['резерв'])
assert conf.read_text().endswith('pre_hook = sensitive\n') and not hook.exists()
backup = pending.parent / json.loads(pending.read_bytes())['id'] / 'certbot'
assert backup.read_text() == standalone and backup.stat().st_mode & 0o777 == 0o600
run(parts=['прервана'])
# A deploy for another lineage must never reload nginx; bad nginx -t stops the hook.
script = original_hook.replace('/usr/sbin/nginx', '/run/bin/nginx').replace('/usr/bin/systemctl', '/run/bin/systemctl')
executable('nginx', 'echo "nginx $*" >> /run/actions; [ ! -e /run/fail ]\n')
executable('systemctl', 'echo "$*" >> /run/actions\n')
for lineage, fail, expect in [('other', False, []), (str(live), True, ['nginx -t']),
                              (str(live), False, ['nginx -t', 'reload nginx'])]:
    actions.write_text('')
    if fail:
        Path('fail').touch()
    result = subprocess.run(['/bin/sh', '-c', script], env={'RENEWED_LINEAGE': lineage})
    assert bool(result.returncode) == fail and actions.read_text().splitlines() == expect
    Path('fail').unlink(missing_ok=True)
print('ok')
