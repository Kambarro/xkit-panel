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
 'is-enabled certbot.timer')
   if [ -e /run/concurrent ] && [ -f /etc/letsencrypt/renewal-hooks/deploy/xkit-panel-nginx ]; then
      echo 'pre_hook = sensitive' >> /etc/letsencrypt/renewal/panel.example.org.conf
   fi
   echo enabled;;
 'is-active certbot.timer') if [ -e /run/inactive ]; then exit 3; fi; echo active;;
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


def run(action='inspect', name=domain, status='warn', parts=()):
    cmd = ['/usr/bin/python3', '-IB', '-c', worker, action, name]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
    line = result.stdout.strip()
    assert line.startswith(status + ':') and result.returncode == (status == 'error'), (status, line, result.returncode)
    assert all(p in line for p in parts), (parts, line)
    assert 'sensitive' not in line and not result.stderr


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


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        requests.append(self.path)
        assert self.headers['Host'] == domain and self.path.startswith('/.well-known/acme-challenge/')
        body = (web / self.path[1:]).read_bytes()
        assert len(body) >= 32
        self.send_response(302 if mode == 'redirect' else 200)
        self.send_header('Location', '/wrong')
        self.end_headers()
        self.wfile.write(body + (b'!' if mode == 'wrong' else b''))


server = HTTPServer(('127.0.0.1', 80), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
hook = hooks / 'deploy/xkit-panel-nginx'

# Doctor previews must not contact ACME or write a probe. A confirmation
# applies to exactly one unchanged renewal file, not just the domain name.
def offer():
    p = subprocess.run(['/usr/bin/python3', '-IB', '-c', worker, 'offer', domain],
                       capture_output=True, text=True, timeout=12)
    status, _, stamp = p.stdout.strip().partition(':')
    assert p.returncode == 0 and status == 'ok' and len(stamp) == 64, status
    return stamp


first = offer()
assert offer() == first and not actions.exists() and not web.exists() and not requests
conf.write_text(standalone + '# updated by operator\n')
run('configure:' + first, status='error', parts=['изменил'])
assert not actions.exists() and not web.exists() and not requests
conf.write_text(standalone)
Path('inactive').touch()
run('offer', status='error')
Path('inactive').unlink()
conf.write_text(standalone + 'pre_hook = sensitive\n')
run('offer', status='error')
conf.write_text(standalone)
set_leaf(issue(key, domain, 'other.example.org'))
run('offer', status='error')
set_leaf(leaf)
assert not actions.exists() and not requests
run('configure:' + offer(), status='ok')
run('offer', status='error')
assert conf.read_text() == webroot and hook.stat().st_mode & 0o100
assert requests and not any((web / '.well-known/acme-challenge').iterdir())
assert actions.read_text().splitlines() == ['reconfigure --cert-name panel.example.org --webroot -w /var/www/xkit-acme --non-interactive --no-directory-hooks -q']
run(status='ok', parts=['webroot', 'hook', 'timer', 'не проверялось'])
actions.unlink()
run('configure', status='ok')
assert actions.read_text().splitlines() == ['renew --cert-name panel.example.org --dry-run --no-random-sleep-on-renew --non-interactive --no-directory-hooks -q']
assert len(set(requests)) == 2
assert 'stop' not in hook.read_text()
assert 'nginx -t && /usr/bin/systemctl reload nginx' in hook.read_text()
actions.unlink()
# Inspect must veto the same names as configure without challenge, key or Certbot.
keyfile = archive / 'privkey1.pem'
private = keyfile.read_bytes()
keyfile.write_bytes(b'not a key')
for cert in (issue(key, 'other.example.org'), issue(key, domain, 'other.example.org'),
             issue(key, domain, cn='other.example.org')):
    set_leaf(cert)
    run(parts=['SAN'])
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
assert not actions.exists() and len(set(requests)) == 2 and conf.read_text() == webroot
assert keyfile.read_bytes() == b'not a key' and not (conf.parent / '.xkit-panel-backup').exists()
keyfile.write_bytes(private)
for path in (alias, other_link, other_cert):
    path.unlink()
original_hook = hook.read_bytes()
hook.unlink()
backup = conf.parent / '.xkit-panel-backup'
certbot_script = Path('bin/certbot').read_text()
# A dry-run never owns a .conf edit, even if it exits successfully.
for status in (0, 1):
    executable('certbot', f'''
echo "$*" >> /run/actions
echo 'pre_hook = sensitive' >> {conf}
exit {status}
''')
    run('configure', status='error', parts=['резерв', 'вручную'])
    assert actions.read_text().startswith('renew ') and not hook.exists()
    assert conf.read_text() == webroot + 'pre_hook = sensitive\n'
    assert backup.read_text() == webroot and backup.stat().st_mode & 0o777 == 0o600
    run(parts=['резерв'])
    actions.unlink()
    backup.unlink()
    conf.write_text(webroot)
# A worker signalled by a lost SSH session must reap the separate session
# leader before returning to the lock holder. An unchanged .conf needs no backup.
for sig in ('HUP', 'TERM', 'INT'):
    executable('certbot', f'''
echo $$ > /run/certbot-pid
kill -{sig} "$PPID"
exec /bin/sleep 20
''')
    run('configure', status='error')
    assert not Path('/proc', Path('certbot-pid').read_text().strip()).exists()
    assert conf.read_text() == webroot and not backup.exists() and not hook.exists()
Path('bin/certbot').write_text(certbot_script)
conf.write_text(standalone)
for mode in ('redirect', 'wrong'):
    run('configure', status='error', parts=['nginx'])
    assert not actions.exists() and not any((web / '.well-known/acme-challenge').iterdir())
mode = 'ok'
# The replacement could be another writer's, including before the first readback.
for bad in (standalone, standalone.replace('standalone', 'dns-secret'), webroot + 'pre_hook = sensitive\n', webroot):
    Path('new').write_text(bad)
    if bad == webroot:
        Path('fail').touch()
    run('configure', status='error', parts=['резерв', 'вручную'])
    assert actions.exists() and conf.read_text() == bad and not hook.exists()
    assert backup.read_text() == standalone and backup.stat().st_mode & 0o777 == 0o600
    backup.unlink()
    conf.write_text(standalone)
    actions.unlink()
Path('fail').unlink()
Path('interrupt').touch()
run('configure', status='error', parts=['резерв', 'вручную'])
assert actions.exists() and conf.read_text() == webroot and not hook.exists()
assert backup.read_text() == standalone
backup.unlink()
conf.write_text(standalone)
actions.unlink()
Path('interrupt').unlink()
requests.clear()


def blocked():
    run('configure', status='error')
    assert not actions.exists() and not requests


for path in (hook, hooks / 'deploy/other', le / 'cli.ini', Path('/root/.config/letsencrypt/cli.ini'),
             conf.with_name(domain + '-0001.conf'), Path('inactive'), Path(str(conf) + '.new')):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('pre-hook = sensitive')
    blocked()
    assert path.read_text() == 'pre-hook = sensitive'
    path.unlink()
for suspect in [standalone.replace('key_type = ecdsa', 'key_type = rsa'), standalone + 'post_hook = sensitive\n', standalone + 'authenticator = standalone\n',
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
for cert in (issue(key, domain, 'other.example.org'), issue(ca, domain), issue(key, domain, cn='other.example.org')):
    set_leaf(cert)
    blocked()
set_leaf(leaf)
Path('ca.pem').rename('untrusted')
blocked()
Path('untrusted').rename('ca.pem')
link = live / 'cert.pem'
target = os.readlink(link)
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
blocked()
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
run('configure', status='error', parts=['резерв'])
assert conf.read_text().endswith('pre_hook = sensitive\n') and not hook.exists()
assert backup.read_text() == standalone and backup.stat().st_mode & 0o777 == 0o600
backup.unlink()
Path('concurrent').unlink()
# A missing live file must not get a green Doctor result.
conf.write_text(webroot)
hook.write_bytes(original_hook)
hook.chmod(0o755)
link.unlink()
run(parts=['Certbot'])
link.symlink_to(target)
# A deploy for another lineage must never reload nginx; bad nginx -t stops the hook.
script = hook.read_text().replace('/usr/sbin/nginx', '/run/bin/nginx').replace('/usr/bin/systemctl', '/run/bin/systemctl')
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
