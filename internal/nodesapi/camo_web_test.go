package nodesapi

import (
	"context"
	_ "embed"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

//go:embed camo_web.py
var camoWebTestScript string

// Unit tests cannot invoke installed services or connect to a real endpoint.
func camoWebUnit(t *testing.T, code string) {
	t.Helper()
	cmd := exec.Command("python3", "-I", "-c", `
import sys, os, subprocess, socket
from pathlib import Path
from unittest.mock import patch
root = Path.cwd()
def unexpected(*args, **kwargs): raise AssertionError(args)
subprocess.run = socket.create_connection = unexpected
env = {'__name__':'test'}
exec(sys.argv[1], env)
globals().update(env)
`+code, camoWebTestScript)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=/nonexistent", "TMPDIR=" + cmd.Dir}
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%v: %s", e, out)
	}
}

func TestCamoWebVerify(t *testing.T) {
	camoWebUnit(t, `
import hashlib
index = root / 'index.html'
index.write_bytes(b'old')
for status, body, valid in [(200,b'old',True),(200,b'oldx',False),(200,b'other',False),(302,b'old',False),(500,b'old',False),(200,b'truncated',False)]:
    with patch('ssl.SSLContext.wrap_socket') as wrap, patch('socket.create_connection') as connect, patch('http.client.HTTPSConnection.response_class') as response:
        reply = response.return_value
        reply.status = status
        reply.length = 99 if body==b'truncated' else None
        reply.read.return_value = b'old' if body==b'truncated' else body
        try: result = verify('web.example.org', index)
        except CamoError: assert not valid
        else: assert valid and result == hashlib.sha256(b'old').hexdigest()
        assert connect.call_args[0][0] == ('127.0.0.1',443)
        assert wrap.call_args[1]['server_hostname']=='web.example.org'
        request=wrap.return_value.sendall.call_args[0][0]
        assert request.startswith(b'GET / HTTP/') and b'Host: web.example.org\r\n' in request
`)
}

func TestCamoWebVoteTimeout(t *testing.T) {
	camoWebUnit(t, `
for port,seconds in [(443,15),(8443,120)]:
    env['TLS_PORT']=port
    with patch('signal.alarm') as alarm, patch('sys.stdin') as stream:
        stream.buffer.readline.return_value=b'commit\n'
        await_commit('digest')
        assert [c.args for c in alarm.call_args_list]==[(seconds,),(0,)],alarm.call_args_list
`)
}

func TestCamoWebRenewalUndoOnMigrationConflict(t *testing.T) {
	camoWebUnit(t, `
domain='web.example.org'
renewal=root/'renewal'/(domain+'.conf')
renewal.parent.mkdir()
pending=renewal.with_suffix('.xkit')
def certbot(*args, **kwargs):
    assert args[:2]==('certbot','certonly')
    renewal.write_text('ours')
env.update(LE=root,run=certbot,lineage=lambda d:'complete' if renewal.exists() else 'absent',
           trusted=lambda p:p.is_file() and not p.is_symlink())
for foreign in (False,True):
    commit=issue(domain,False,'absent')
    assert pending.exists() and not renewal.exists()
    try:
        with ExitStack() as undo:
            commit(undo)
            assert renewal.exists() and not pending.exists()
            if foreign: renewal.write_text('foreign')
            raise CamoError('late conflict')
    except CamoError: pass
    if foreign: assert renewal.read_text()=='foreign' and not pending.exists()
    else:
        assert not renewal.exists() and pending.read_text()=='ours'
        pending.unlink()
`)
}

func TestCamoWebArchive(t *testing.T) {
	camoWebUnit(t, `
import tarfile, io, tempfile, stat

def archive(name, typ=tarfile.REGTYPE, mode=0o644, body=b'css'):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        for path, kind, perms, data in [('./',tarfile.DIRTYPE,0o755,b''), ('./index.html',tarfile.REGTYPE,0o644,b'page'),(name,typ,mode,body)]:
            info=tarfile.TarInfo(path)
            info.type,info.mode,info.size=kind,perms,len(data)
            if info.islnk() or info.issym(): info.linkname='../outside'
            tar.addfile(info,io.BytesIO(data))
    return buf.getvalue()
for valid,payload in [(True,archive('./css/style.css')), (True,archive('./.well-known/security.txt')),
 (False,archive('index.html')), (False,archive('../outside')), (False,archive('assets/../../escape.js')),
 (False,archive(str(root/'outside.css'))), (False,archive('foo.php')), (False,archive('foo.CGI')),
 (False,archive('source.css',mode=0o755)), (False,archive('.env')), (False,archive('foo.css',body=b'#!/bin/sh')),
 (False,archive('foo.css',tarfile.SYMTYPE)), (False,archive('foo.css',tarfile.LNKTYPE)), (False,archive('foo.css',tarfile.FIFOTYPE)),
 (False,archive('foo.css')[:-4]), (False,b'not a tar')]:
    with tempfile.TemporaryDirectory() as d:
        try: unpack(io.BytesIO(payload), Path(d))
        except CamoError: assert not valid
        else:
            assert valid
            assert (Path(d)/'index.html').read_bytes()==b'page'
            assert stat.S_IMODE(Path(d).stat().st_mode)==0o755
            assert stat.S_IMODE((Path(d)/'index.html').stat().st_mode)==0o644
assert not (root/'outside.css').exists()
# Compressed size is not a limit on extracted bytes.
with tempfile.TemporaryDirectory() as d:
    try: unpack(io.BytesIO(archive('large.png',body=bytes(10 << 20))), Path(d))
    except CamoError: pass
    else: raise AssertionError('oversized site accepted')
`)
}

// Actual nginx, sockets and TLS. No access to host services, configs, network or PID space.
func TestCamoWebNamespace(t *testing.T) {
	for _, auth := range []string{"nginx", "webroot", "local-tls", "migration"} {
		t.Run(auth, func(t *testing.T) { camoWebNamespace(t, auth) })
	}
}

func camoWebNamespace(t *testing.T, auth string) {
	for _, name := range []string{"unshare", "ip", "nginx", "openssl", "mount", "python3"} {
		if _, e := exec.LookPath(name); e != nil {
			t.Skip(name + " unavailable")
		}
	}
	flags := []string{"-Urnmpf", "--mount-proc", "--propagation", "private"}
	if out, e := exec.Command("unshare", append(flags, "true")...).CombinedOutput(); e != nil {
		t.Skipf("no namespaces: %s", out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	tools, err := filepath.Abs("../../tools")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/sh", "-ec", camoWebLab, "lab", camoWebTestScript, auth, tools)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/run", "OPENSSL_CONF=/dev/null", "SSL_CERT_FILE=/run/ca.crt"}
	cmd.Dir = t.TempDir()
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%v: %s", e, out)
	}
}

const camoWebLab = `
ip link set lo up
umask 022
for dir in /run /var /etc /tmp; do mount -t tmpfs -o mode=0755 none "$dir"; done
cd /run
: >commands
mkdir -p bin /var/cache/nginx /var/log/nginx /var/lib/nginx /etc/nginx/conf.d /etc/nginx/sites-enabled /etc/nginx/sites-available /run/systemd/system
printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd
printf 'root:x:0:\n' >/etc/group
cat >/etc/nginx/nginx.conf <<'EOF'
user root root;
pid /run/nginx.pid;
error_log /run/error.log;
events {}
http { access_log off; include /etc/nginx/conf.d/*.conf; include /etc/nginx/sites-enabled/*; }
EOF
cat >bin/systemctl <<'EOF'
#!/bin/sh
echo "$*" >> /run/commands
for unit do :; done
if test "$unit" = nginx.service; then unit=nginx; fi
case "$1" in
 show) case "$*" in
   *xray.service) if test -f /run/inactive; then echo ActiveState=inactive; else echo ActiveState=active; fi
      printf 'MainPID='; /bin/cat /run/xray.pid;;
   *MainPID*) test -x /run/bin/nginx || exit 4; if test -s /run/nginx.pid; then /bin/cat /run/nginx.pid; else echo 0; fi;;
   *) if ! test -x /run/bin/"${unit%.timer}"; then printf 'LoadState=not-found\nActiveState=inactive\nUnitFileState=\n'; exit 0; fi
      echo LoadState=loaded
      if test -f "/run/$unit.enabled"; then echo UnitFileState=enabled; else echo UnitFileState=disabled; fi
      if test -f "/run/$unit.pid"; then echo ActiveState=active; else echo ActiveState=inactive; fi;;
   esac;;
 mask) /bin/ln -s /dev/null /run/systemd/system/nginx.service; if test -f /run/fail-mask; then exit 1; fi;;
 unmask) if test -f /run/fail-unmask; then exit 1; fi; /bin/rm /run/systemd/system/nginx.service;;
 daemon-reload) :;;
 start) if test "$unit" = nginx; then nginx; else /bin/touch /run/certbot.timer.pid; fi;;
 reload) if test -f /run/fail-reload; then /bin/rm /run/fail-reload; exit 1; fi; nginx -s reload;;
 stop) if test "$unit" = nginx; then
    # systemctl stop waits for shutdown; nginx -s stop only sends a signal.
    nginx -s stop || exit 1
    left=100
    while test -e /run/nginx.pid; do
        test "$left" -gt 0 || exit 1
        /bin/sleep .02
        left=$((left-1))
    done
 else /bin/rm -f /run/certbot.timer.pid; fi;;
 enable) /bin/touch "/run/$unit.enabled"
    if test "$2" = --now; then /bin/touch "/run/$unit.pid"; fi
    if test -f "/run/fail-$unit"; then exit 6; fi;;
 disable) /bin/rm -f "/run/$unit.enabled";;
 *) exit 99;;
esac
EOF
cat >bin/apt-get <<'EOF'
#!/bin/sh
set -e
echo "$*" >> /run/commands
case "$*" in
 *install*) test -L /run/systemd/system/nginx.service
 if test -f /run/slow; then
    /bin/touch /run/installing
    /bin/sleep 5
    /bin/touch /run/orphan
    exit 1
 fi
 /bin/ln -s /usr/sbin/nginx /run/bin/nginx
 /bin/ln -s /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default
 /bin/mv /run/issue /run/bin/certbot
 /bin/touch /run/nginx.enabled /run/certbot.timer.enabled /run/certbot.timer.pid;;
esac
EOF
cat >issue <<'EOF'
#!/bin/sh
set -e
echo "$*" >> /run/commands
if test "$1" = plugins; then
 test "$2" = --authenticators
 echo '* webroot'
 if test -f /run/no-plugin; then echo '* nginx-other'; else echo '* nginx'; fi
 exit 0
fi
while [ $# -gt 0 ]; do
 case $1 in -w|--webroot-path) web=$2;; -d) domain=$2;; --keep-until-expiring) keep=yes;; esac; shift
done
[ "$domain" = web.example.org ] && [ -n "$web" ] || exit 1
/bin/mkdir -p "$web/.well-known/acme-challenge"
echo challenge >"$web/.well-known/acme-challenge/probe"
/usr/bin/python3 -c 'import http.client; c=http.client.HTTPConnection("127.0.0.1",80); c.request("GET","/.well-known/acme-challenge/probe",headers={"Host":"web.example.org"}); assert c.getresponse().read()==b"challenge\n"'
if test -f /run/fail; then echo sensitive-token >&2; exit 2; fi
live=/etc/letsencrypt/live/$domain
arc=/etc/letsencrypt/archive/$domain
renew=/etc/letsencrypt/renewal/$domain.conf
if test -f "$renew"; then
 test "$keep" = yes
 for f in cert chain fullchain privkey; do test -L "$live/$f.pem" && test -f "$live/$f.pem" || exit 3; done
 exit 0
fi
echo "$domain" >> /run/issued
exec /bin/sh /run/fixture "$domain" "$web"
EOF
cat >fixture <<'EOF'
set -e
domain=$1; web=$2
live=/etc/letsencrypt/live/$domain
arc=/etc/letsencrypt/archive/$domain
renew=/etc/letsencrypt/renewal/$domain.conf
/bin/mkdir -p "$live" "$arc" /etc/letsencrypt/renewal
/bin/cp /run/server.crt "$arc/cert1.pem"
/bin/cp /run/ca.crt "$arc/chain1.pem"
/bin/cat /run/server.crt /run/ca.crt >"$arc/fullchain1.pem"
/bin/cp /run/server.key "$arc/privkey1.pem"
echo "version = 4.0.0" >"$renew"
echo "archive_dir = $arc" >>"$renew"
for f in cert chain fullchain privkey; do
 /bin/ln -s "../../archive/$domain/${f}1.pem" "$live/$f.pem"
 echo "$f = $live/$f.pem" >>"$renew"
done
printf '[renewalparams]\naccount = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\ninstaller = None\nserver = https://acme-v02.api.letsencrypt.org/directory\nkey_type = ecdsa\nauthenticator = webroot\nwebroot_path = %s,\n[[webroot_map]]\n%s = %s\n' "$web" "$domain" "$web" >>"$renew"
EOF
chmod +x bin/* issue
ln -s /usr/bin/openssl bin/openssl
case "$2" in local-tls|migration) cp /usr/bin/python3 bin/xray;; esac
printf '[req]\ndistinguished_name=dn\n[dn]\n' > req.conf
openssl req -config req.conf -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=test -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash -keyout ca.key -out ca.crt
openssl req -config req.conf -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=web.example.org -keyout server.key -out server.csr
printf 'subjectAltName=DNS:web.example.org\nauthorityKeyIdentifier=keyid:always\n' > san
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile san -out server.crt
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 1 -extfile san -out another.crt
printf 'subjectAltName=DNS:web.example.org,DNS:other.example.org\n' > san
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 1 -extfile san -out multi.crt
if test "$2" = migration; then
    ln -s /usr/sbin/nginx bin/nginx
    mv issue bin/certbot
    /bin/sh fixture web.example.org /var/www/xkit-node-acme
    /usr/bin/python3 -IB "$3/camo_sitegen.py" --out /var/www/camo --seed fixture --domain web.example.org --node fixture -q
fi
PATH=/run/bin /usr/bin/python3 - "$1" "$2" <<'PY'
import sys, tarfile, io, subprocess, hashlib, os, time, socket
from pathlib import Path
site=Path('/var/www/camo'); index=site/'index.html'
conf=Path('/etc/nginx/conf.d/xkit-node-camo.conf'); log=Path('commands')
def archive(page):
    buf=io.BytesIO()
    if page:
        with tarfile.open(fileobj=buf,mode='w:gz') as tar:
            h=tarfile.TarInfo('index.html');h.size=len(page);tar.addfile(h,io.BytesIO(page))
    return buf.getvalue()
mode=['local-tls'] if sys.argv[2] in ('local-tls','migration') else []
# Only tmpfs paths have a mapped root owner in the user namespace.
if mode: sys.argv[1]=sys.argv[1].replace('/usr/local/bin/xray','/run/bin/xray')
def run(action, page=None, failure=False, domain='web.example.org', trust='ca.crt', raw=None, args=mode):
    p=subprocess.run([sys.executable,'-I','-c',sys.argv[1],domain,action,*args],input=archive(page) if raw is None else raw,capture_output=True,env=dict(os.environ,SSL_CERT_FILE='/run/'+trust))
    if failure:
        assert p.returncode and not p.stdout and p.stderr and b'sensitive-token' not in p.stderr and b'Traceback' not in p.stderr,p.stderr
    else:
        assert p.returncode==0 and p.stdout==b'CAMO_READY '+hashlib.sha256(index.read_bytes()).hexdigest().encode()+b'\n',(p.stderr.decode(), log.read_text() if log.exists() else '',Path('error.log').read_text() if Path('error.log').exists() else '')
def begin(action,page,script=sys.argv[1],args=mode):
    p=subprocess.Popen([sys.executable,'-I','-c',script,'web.example.org',action+'-confirm',*args],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    data=archive(page)
    p.stdin.write(str(len(data)).encode()+b'\n'+data);p.stdin.flush()
    return p
def confirm(action,page,reply,expected):
    p=begin(action,page)
    digest=hashlib.sha256(expected).hexdigest().encode()+b'\n'
    line=p.stdout.readline()
    assert line==b'CAMO_VERIFY '+digest,(line,p.stderr.read().decode())
    assert index.read_bytes()==expected and p.poll() is None
    if reply==b'timeout':
        started=time.monotonic()
        p.stdin.write(b'comm');p.stdin.flush()
        p.wait(timeout=18)
        assert 14<=time.monotonic()-started<=17
    elif reply==b'signal':
        import signal
        p.send_signal(signal.SIGHUP)
        p.wait(timeout=4)
    out,err=p.communicate(reply,timeout=5)
    if reply==b'commit\n':
        assert p.returncode==0 and out==b'CAMO_READY '+digest,(out,err)
    else:
        assert p.returncode and not out and b'Traceback' not in err,(out,err)
if mode:
    # A separate executable and a real listening inode, not a mocked /proc table.
    xray=subprocess.Popen(['/run/bin/xray','-I','-c','''
import socket, sys
s=socket.socket();s.bind(('0.0.0.0',443));s.listen()
print('ready',flush=True)
sys.stdin.read()
'''],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    assert xray.stdout.readline()==b'ready\n'
    pid=Path('xray.pid')
    if sys.argv[2]=='migration':
        import http.client, ssl
        pid.write_text(str(xray.pid)+'\n')
        default=Path('/etc/nginx/sites-enabled/default')
        stock=Path('/etc/nginx/sites-available/default')
        stock.write_text('server { listen 80 default_server; location / { return 200 stock; } }\n')
        default.symlink_to(stock)
        dpkg=Path('bin/dpkg-query')
        dpkg.write_text('#!/bin/sh\necho " '+str(stock)+' '+hashlib.md5(stock.read_bytes()).hexdigest()+'"\n');dpkg.chmod(0o755)
        subprocess.run(['systemctl','start','nginx'],check=True)
        le=Path('/etc/letsencrypt')
        hook=le/'renewal-hooks/deploy/xkit-node-camo'
        renewal=le/'renewal/web.example.org.conf'
        webroot=renewal.read_bytes()
        settings=webroot.split(b'authenticator =')[0].replace(b'installer = None',b'installer = nginx')+b'authenticator = nginx\n'
        renewal.write_bytes(settings)
        marker='if __name__ == "__main__":'
        worker=sys.argv[1].replace(marker,"""
def lock_migration(locks):
    lock_directory(locks, Path('/run'))
def migration_prepare(domain, undo):
    assert check(domain)==hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()
    Path('prepared').touch()
    undo.callback(Path('prepared').unlink)
    return lambda: Path('committed').touch()
"""+marker)
        def snapshot():
            paths=[site,*site.rglob('*'),stock,renewal,*le.glob('archive/*/*.pem'),*le.glob('live/*/*.pem')]
            return {p:(p.lstat().st_ino,p.lstat().st_ctime_ns,p.read_bytes() if p.is_file() else None) for p in paths}
        def rolled_back():
            assert default.is_symlink() and default.resolve()==stock and not conf.exists() and not hook.exists()
            assert not Path('prepared').exists() and not Path('committed').exists()
            assert not Path('nginx.enabled').exists() and not Path('certbot.timer.pid').exists()
            for i in range(100):
                c=http.client.HTTPConnection('127.0.0.1',80,timeout=1)
                c.request('GET','/',headers={'Host':'web.example.org'})
                body=c.getresponse().read();c.close()
                if body==b'stock':
                    with socket.socket() as s:
                        if s.connect_ex(('127.0.0.1',8443))!=0: return
                time.sleep(.02)
            raise AssertionError('stock nginx not restored')
        digest=hashlib.sha256(index.read_bytes()).hexdigest().encode()+b'\n'
        def preview(fallback=b'ignored fallback'):
            p=begin('repair',fallback,worker)
            line=p.stdout.readline()
            assert line==b'CAMO_VERIFY '+digest,(line,p.stderr.read())
            assert Path('prepared').exists() and not Path('committed').exists()
            return p
        def refuse_legacy(action='repair',script=worker):
            before=log.read_text()
            p=begin(action,b'ignored fallback',script)
            out,err=p.communicate(b'no\n',timeout=6)
            assert p.returncode and not out and err.startswith(b'CAMO_ERROR '),(out,err)
            ops=log.read_text()[len(before):].splitlines()
            assert all(op.startswith(('show ','plugins ')) for op in ops),ops
            assert not conf.exists() and not hook.exists() and not Path('prepared').exists()
        refuse_legacy(script=sys.argv[1])
        # The user namespace maps only one UID; emulate a different file owner.
        refuse_legacy(script=worker.replace(marker, 'os.geteuid = lambda: 1234\n'+marker))
        refuse_legacy(action='publish')
        default.unlink();refuse_legacy();default.symlink_to(stock)
        original_stock=stock.read_bytes()
        stock.write_bytes(original_stock+b'# edited\n');refuse_legacy();stock.write_bytes(original_stock)
        for f in (conf.with_name('other.conf'),default.with_name('other'),Path('/var/www/html/index.html')):
            f.parent.mkdir(exist_ok=True)
            f.write_bytes(b'# other');refuse_legacy();assert f.read_bytes()==b'# other';f.unlink()
        le.rename('/etc/saved');refuse_legacy();Path('/etc/saved').rename(le)
        renewal.write_bytes(webroot);refuse_legacy();renewal.write_bytes(settings)
        Path('inactive').touch();refuse_legacy();Path('inactive').unlink()
        page=site/'about/index.html'
        page.rename('/var/www/saved');page.symlink_to('/var/www/saved');refuse_legacy()
        page.unlink();Path('/var/www/saved').rename(page)
        page.chmod(0o666);refuse_legacy();page.chmod(0o644)
        extra=site/'assets/test.js'
        extra.write_bytes(b'#!/bin/sh');refuse_legacy();extra.unlink()
        original_index=index.read_bytes()
        canonical=b'<link rel="canonical" href="https://web.example.org/">'
        referrer=b'<meta name="referrer" content="no-referrer">'
        for data in (b'',b'owner site',original_index.replace(b'web.example.org',b'other.example.org'),
                     b'<html><head>'+canonical+referrer+b'</head><body>Owner site</body></html>',
                     b'<!-- '+canonical+referrer+b' -->Owner site',
                     original_index.replace(canonical,b'<!-- '+canonical+b' -->'),
                     original_index.replace(referrer,b'<!-- '+referrer+b' -->'),
                     original_index.replace(canonical,canonical+canonical),
                     original_index.replace(b'name="viewport"',b'name="referrer"'),
                     original_index.replace(b'href="/login/"',b'href="/elsewhere/"')):
            assert data!=original_index
            index.write_bytes(data);refuse_legacy();assert index.read_bytes()==data
        index.write_bytes(original_index)
        for f in (page,site/'assets/app.js',site/'signup/index.html'):
            f.rename('/var/www/saved');refuse_legacy();Path('/var/www/saved').rename(f)
        for f,old,new in [(page,b'web.example.org/about/',b'web.example.org/pricing/'),
                          (site/'login/index.html',b'data-kind="login"',b'data-kind="signup"'),
                          (site/'assets/app.js',b'auth-form',b'other-form')]:
            previous=f.read_bytes();assert old in previous
            f.write_bytes(previous.replace(old,new));refuse_legacy();f.write_bytes(previous)
        # Archives generated on the master omit the private generator metadata.
        (site/'meta.json').rename('/var/www/meta.json')
        p=preview();p.communicate(b'no\n',timeout=5);assert p.returncode
        rolled_back();Path('/var/www/meta.json').rename(site/'meta.json')
        css=site/'assets/style.css'
        site.rename('/var/www/original');site.symlink_to('/var/www/original');refuse_legacy()
        site.unlink();Path('/var/www/original').rename(site)
        os.link(index,site/'copy.html');refuse_legacy();(site/'copy.html').unlink()
        # Bind the original snapshot before any slow package/config check.
        original_query=dpkg.read_text()
        dpkg.write_text(original_query+'if ! test -f /run/once; then printf x >> /var/www/camo/assets/style.css; : >/run/once; fi\n')
        previous=css.read_bytes()
        refuse_legacy()
        assert css.read_bytes()==previous+b'x'
        css.write_bytes(previous);dpkg.write_text(original_query)
        for path in (css,page,renewal):
            previous=path.read_bytes()
            p=preview()
            if path==css:
                path.write_bytes(previous[:-1]+b'!')
            elif path==page:
                path.rename('/var/www/previous');path.write_bytes(previous)
            else:
                path.write_bytes(previous+b'# concurrent renewal edit\n')
            changed=snapshot()
            out,err=p.communicate(b'commit\n',timeout=5)
            assert p.returncode and not out and snapshot()==changed,(path,out,err)
            rolled_back()
            if path==page: Path('/var/www/previous').replace(page)
            else: path.write_bytes(previous)
        for path in (hook,conf,Path('/var/www/html/index.html')):
            p=preview()
            path.write_bytes(b'# concurrent writer\n')
            out,err=p.communicate(b'commit\n',timeout=5)
            assert p.returncode and not out and path.read_bytes()==b'# concurrent writer\n',(path,out,err)
            path.unlink()
            rolled_back()
        # Replace the public name at the syscall, after the last preflight check.
        race='''
target=Path(TARGET)
rename=ctypes.CDLL(None).renameat2
unlink=os.unlink
def interfere():
    before=target.lstat()
    replacement=target.with_name('replacement')
    if target.is_symlink():
        replacement.symlink_to(os.readlink(target))
    elif EDIT:
        replacement=target
        replacement.write_bytes(b'#'+b' '*(before.st_size-1))
    else:
        replacement.write_bytes(target.read_bytes())
        replacement.chmod(before.st_mode)
    os.utime(replacement,ns=(before.st_atime_ns,before.st_mtime_ns),follow_symlinks=False)
    replacement.replace(target)
    Path('raced').write_text(str(target.lstat().st_ino))
class Race:
    def renameat2(self,srcfd,src,dstfd,dst,flags):
        if src!=os.fsencode(target): return rename(srcfd,src,dstfd,dst,flags)
        saved=Path(os.fsdecode(dst))
        assert flags==1 and not list(saved.parent.iterdir()) and saved.parent.stat().st_mode & 0o777==0o700
        interfere()
        result=rename(srcfd,src,dstfd,dst,flags)
        if COLLIDE:
            target.write_bytes(b'# another writer')
            Path('displaced').write_text(str(saved))
        return result
ctypes.CDLL=lambda *args,**kwargs:Race()
def race_unlink(path,*args,**kwargs):
    if Path(path)==target: interfere()
    return unlink(path,*args,**kwargs)
os.unlink=race_unlink
'''
        for path,edit,collide in [(conf,True,False),(hook,False,False),(default,False,False),(hook,False,True)]:
            inject=race.replace('TARGET',repr(str(path))).replace('EDIT',str(edit)).replace('COLLIDE',str(collide))
            p=begin('repair',b'',worker.replace(marker,inject+marker))
            if path!=default: assert p.stdout.readline()==b'CAMO_VERIFY '+digest
            out,err=p.communicate(b'no\n',timeout=5)
            assert p.returncode and not out and err.startswith(b'CAMO_ERROR '),(path,out,err)
            inode=int(Path('raced').read_text());Path('raced').unlink()
            if collide:
                saved=Path(Path('displaced').read_text())
                assert path.read_bytes()==b'# another writer' and saved.lstat().st_ino==inode
                saved.unlink();saved.parent.rmdir()
            else:
                assert os.path.lexists(path) and path.lstat().st_ino==inode,path
            if path!=default: path.unlink()
            rolled_back()
        original=snapshot()
        p=preview()
        out,err=p.communicate(b'no\n',timeout=5)
        assert p.returncode and not out and snapshot()==original,(out,err)
        rolled_back()
        p=preview(b'')
        out,err=p.communicate(b'commit\n',timeout=5)
        assert not p.returncode and out==b'CAMO_READY '+digest and Path('committed').exists(),(out,err)
        assert not default.is_symlink() and snapshot()==original and xray.poll() is None
        run('check')
        for path,status,body in [('/about/',200,(site/'about/index.html').read_bytes()),('/meta.json',404,None)]:
            c=http.client.HTTPSConnection('web.example.org',8443,timeout=2)
            c.sock=ssl.create_default_context().wrap_socket(socket.create_connection(('127.0.0.1',8443)),server_hostname=c.host)
            c.request('GET',path);response=c.getresponse()
            assert response.status==status and (body is None or response.read()==body)
            c.close()
        assert 'certonly' not in log.read_text() and 'renew ' not in log.read_text() and not Path('issued').exists()
        sys.exit(0)
    def refuse(args=mode,page=None):
        before=log.read_text()
        p=begin('publish' if page else 'repair',page,args=args)
        assert not p.stdout.readline() and p.wait(timeout=3) and p.stderr.read().startswith(b'CAMO_ERROR ')
        assert all(op.startswith('show ') for op in log.read_text()[len(before):].splitlines())
    pid.write_text(str(os.getpid()))
    refuse(page=b'unsafe')
    pid.write_text(str(xray.pid)+'\n')
    Path('inactive').touch();refuse(page=b'unsafe');Path('inactive').unlink()
    for host,port in [('::1',443),('::',8443),('::1',8443),('0.0.0.0',8443),('127.0.0.1',8443)]:
        with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET) as other:
            other.bind((host,port));other.listen()
            refuse(page=b'unsafe')
    site.mkdir(parents=True,exist_ok=True);index.write_bytes(b'owner')
    refuse()
    assert index.read_bytes()==b'owner' and 'install' not in log.read_text()
    index.unlink();site.rmdir()
    confirm('publish',b'preview',b'',b'preview')
    assert not Path('nginx.pid').exists(), 'nginx still running after rollback'
    assert not conf.exists() and not index.exists() and not list(Path('/etc/letsencrypt/renewal').glob('*.conf'))
    confirm('publish',b'local',b'commit\n',b'local')
    assert [l.strip() for l in conf.read_text().splitlines() if ' ssl;' in l]==['listen 127.0.0.1:8443 ssl;']
    run('check');run('check',failure=True,trust='missing')
    Path('/etc/letsencrypt/live/web.example.org/fullchain.pem').resolve().unlink()
    confirm('repair',b'',b'commit\n',b'local')
    marker='if __name__ == "__main__":'
    hook='''
def lock_migration(locks):
    lock_directory(locks, Path('/run'))
def migration_prepare(domain, undo):
    global deadline
    assert remaining()>110 and check(domain)==hashlib.sha256(b'new').hexdigest()
    assert Path('nginx.enabled').exists() and Path('certbot.timer.enabled').exists()
    def restore_target():
        assert remaining()>30 and (SITE/'index.html').read_bytes()==b'new'
        Path('prepared').unlink()
    undo.callback(restore_target)
    Path('prepared').touch()
    deadline=time.monotonic()+1
'''
    p=begin('publish',b'new',sys.argv[1].replace(marker,hook+marker))
    assert p.stdout.readline().startswith(b'CAMO_VERIFY ') and Path('prepared').exists()
    time.sleep(1.1)
    out,err=p.communicate(b'',timeout=5)
    assert p.returncode and not out and not Path('prepared').exists() and index.read_bytes()==b'local',(out,err)
    for reply in (b'',b'signal',b'no\n'):
        confirm('publish',b'tentative',reply,b'tentative')
        assert index.read_bytes()==b'local'
        run('check')
    assert xray.poll() is None and all('xray' not in op or op.startswith('show ') for op in log.read_text().splitlines())
    xray.communicate(timeout=3)
    run('check')  # 443 may also be free before the tunnel starts.
    refuse(args=[])  # Even a free public socket is not permission to move nginx.
    p=begin('publish',b'race')
    assert p.stdout.readline().startswith(b'CAMO_VERIFY ')
    with socket.socket(socket.AF_INET6) as other:
        other.bind(('::1',8443));other.listen()
        run('check',failure=True)
        out,err=p.communicate(b'commit\n',timeout=5)
        assert p.returncode and not out and index.read_bytes()==b'local',(out,err)
    run('check')
    # Stale on-disk config must not hide a wildcard in the running nginx.
    original=conf.read_text()
    conf.write_text(original.replace('127.0.0.1:8443','[::]:8443'))
    subprocess.run(['nginx','-s','reload'],check=True)
    for i in range(100):
        try:
            socket.create_connection(('::1',8443),.2).close();break
        except OSError: time.sleep(.02)
    else: raise AssertionError('no IPv6 listener')
    conf.write_text(original)
    refuse();run('check',failure=True)
    sys.exit(0)
run('check',failure=True)
for domain in ('127.0.0.1','-x.example.org','thing','x.example.org;','in\nvalid.org'):
    run('publish',b'unsafe',True,domain)
for port in (80,443):
    with socket.socket() as other:
        other.bind(('0.0.0.0',port)); other.listen()
        run('publish',b'conflict',True)
        assert not conf.exists() and not index.exists()
        assert 'install' not in log.read_text()
foreign=Path('/etc/nginx/sites-enabled/default')
foreign.symlink_to('/etc/nginx/sites-available/default')
run('publish',b'unsafe',True)
assert foreign.is_symlink() and 'install' not in log.read_text()
foreign.unlink()
conf.write_text('server { listen 80; }')
run('publish',b'unsafe',True)
assert conf.read_text()=='server { listen 80; }'
conf.unlink()
conf.symlink_to('/run/unrelated')
run('publish',b'unsafe',True)
assert not Path('/run/unrelated').exists()
conf.unlink()
mask=Path('/run/systemd/system/nginx.service')
Path('fail-mask').touch()
run('publish',b'mask',True)
assert not mask.is_symlink()
Path('fail-mask').unlink()
Path('slow').touch()
for cancel in ('eof','hangup','deadline'):
    script=sys.argv[1]
    if cancel=='deadline':
        script=script.replace('WORK_SECONDS = 135', 'WORK_SECONDS = 1')
        Path('fail-unmask').touch()
    p=begin('publish',b'slow',script)
    for i in range(150):
        if Path('installing').exists():break
        time.sleep(.01)
    assert Path('installing').exists() and mask.is_symlink()
    if cancel=='eof': p.stdin.close()
    if cancel=='hangup':
        import signal
        p.send_signal(signal.SIGHUP)
    assert p.wait(timeout=4) and not p.stdout.read()
    assert not mask.is_symlink() and not conf.exists() and not index.exists()
    Path('installing').unlink()
Path('fail-unmask').unlink(); Path('slow').unlink()
cli=Path('/etc/letsencrypt/cli.ini');cli.parent.mkdir(exist_ok=True)
ubuntu='# Ubuntu\nmax-log-backups = 0\npreconfigured-renewal = True\n'
user_cli=Path.home()/'.config/letsencrypt/cli.ini'
user_cli.parent.mkdir(parents=True,exist_ok=True)
for path,extra in [(cli,'pre-hook = unknown'), (cli,'preconfigured-renewal = False'),
                   (cli,'preconfigured-renewal = True'), (cli,'max-log-backups = 0'),
                   (user_cli,'preconfigured-renewal = True')]:
    cli.write_text(ubuntu)
    path.write_text(path.read_text()+extra+'\n' if path==cli else extra+'\n')
    before=log.read_text()
    run('publish',b'unsafe',True)
    assert log.read_text()==before
    path.unlink()
cli.write_text(ubuntu)
Path('fail').touch()
run('publish',b'broken',True)
assert 'certonly --webroot' in log.read_text()[len(before):], 'Ubuntu cli.ini blocked webroot issuance'
assert not conf.exists() and not index.exists()
Path('fail').unlink()
for i in range(50):
    if not Path('nginx.pid').exists():break
    time.sleep(.02)
assert not Path('nginx.pid').exists()
units=[Path(f'{name}.{state}') for name in ('nginx','certbot.timer') for state in ('enabled','pid')]
def unit_state(): return [p.exists() for p in units]
assert not any(unit_state()),unit_state()
# A preinstalled distribution vhost is not an arbitrary user site. The
# default symlink must be restored on ACME failure, not the package file.
stock=Path('/etc/nginx/sites-available/default')
stock.write_text('server { listen 80 default_server; root /var/www/html; }\n')
default=Path('/etc/nginx/sites-enabled/default');default.symlink_to(stock)
webroot=Path('/var/www/html');webroot.mkdir(exist_ok=True)
welcome=webroot/'index.nginx-debian.html';welcome.write_text('Welcome to nginx!')
dpkg=Path('bin/dpkg-query')
dpkg.write_text('#!/bin/sh\necho " '+str(stock)+' '+hashlib.md5(stock.read_bytes()).hexdigest()+'"\n');dpkg.chmod(0o755)
subprocess.run(['systemctl','start','nginx'],check=True)
custom=webroot/'index.html';custom.write_text('owner site')
run('repair',b'first',True);assert default.is_symlink() and custom.read_text()=='owner site'
custom.unlink();welcome.unlink()
Path('fail').touch();run('repair',b'first',True);Path('fail').unlink()
assert default.is_symlink() and not conf.exists()
# Let the previous nginx workers release their sockets after rollback.
time.sleep(.4)
renewal=Path('/etc/letsencrypt/renewal/web.example.org.conf')
live=Path('/etc/letsencrypt/live/web.example.org')
units[2].touch();units[3].touch()
for reply in (b'',b'no\n'):
    confirm('publish',b'preview',reply,b'preview')
    assert default.is_symlink() and not conf.exists() and not index.exists()
    assert unit_state()==[False,True,True,True],unit_state()
    assert not list(renewal.parent.glob('*.conf')), 'active renewal after rejected first publish'
    assert Path('issued').read_text()=='web.example.org\n'
    assert (live/'privkey.pem').read_bytes()==Path('server.key').read_bytes()
    time.sleep(.4)
# A successful vote cannot overwrite a concurrent renewal or publish a changed one.
pending=renewal.with_suffix('.xkit')
saved=pending.read_bytes()
if sys.argv[2]=='nginx':
    # Reuse the local CA fixture, not the webroot renewal or a real ACME call.
    stock_renewal=saved.split(b'authenticator =')[0].replace(b'installer = None',b'installer = nginx')+b'authenticator = nginx\n'
    pending.unlink()
    renewal.write_bytes(stock_renewal)
    hook=Path('/etc/letsencrypt/renewal-hooks/deploy/xkit-node-camo')
    def snapshot():
        return [(p,p.stat().st_ino,p.read_bytes()) for p in (cli,renewal,*sorted(live.glob('*.pem')))]
    original=snapshot()
    def reject_stock():
        before=log.read_text()
        run('repair',b'unsafe',True)
        ops=log.read_text()[len(before):].splitlines()
        assert all(op.startswith(('show ','plugins ')) for op in ops),ops
        assert default.is_symlink() and not conf.exists() and not index.exists()
    Path('no-plugin').touch();reject_stock();Path('no-plugin').unlink()
    for extra in (b'autorenew = False', b'authenticator = nginx', b'pre_hook = custom',
                  b'post_hook = custom', b'renew_hook = custom', b'deploy_hook = custom',
                  b'nginx_server_root = /other', b'webroot_path = /var/www/xkit-node-acme,', b'[[webroot_map]]'):
        renewal.write_bytes(stock_renewal+extra+b'\n')
        reject_stock()
    for a,b in [(b'installer = nginx',b'installer = custom'), (b'/live/',b'/other/'),
                (b'api.letsencrypt.org',b'other.example.org')]:
        renewal.write_bytes(stock_renewal.replace(a,b))
        reject_stock()
    renewal.write_bytes(stock_renewal)
    renewal.rename(pending);reject_stock();pending.rename(renewal)
    duplicate=renewal.with_name('web.example.org-0001.conf')
    duplicate.write_bytes(stock_renewal);reject_stock();duplicate.unlink()
    foreign_hook=hook.with_name('custom')
    foreign_hook.touch(mode=0o755);reject_stock();foreign_hook.unlink()
    newer=(live/'cert.pem').resolve().with_name('cert2.pem')
    newer.write_bytes(Path('another.crt').read_bytes());reject_stock();newer.unlink()
    for name,file in [('privkey','ca.key'),('cert','another.crt'),('cert','multi.crt')]:
        path=live/(name+'.pem')
        data=path.read_bytes()
        path.write_bytes(Path(file).read_bytes());reject_stock();path.write_bytes(data)
    key=(live/'privkey.pem').resolve()
    key.chmod(0o644);reject_stock();key.chmod(0o600)
    key.rename('/etc/letsencrypt/saved.key');reject_stock();Path('/etc/letsencrypt/saved.key').rename(key)
    before=log.read_text()
    confirm('repair',b'preview',b'no\n',b'preview')
    assert default.is_symlink() and not conf.exists() and not index.exists() and not hook.exists()
    assert unit_state()==[False,True,True,True] and snapshot()==original
    time.sleep(.4)
    confirm('repair',b'first',b'commit\n',b'first')
    confirm('repair',b'ignored',b'commit\n',b'first')
    for installer in (b'installer = None\n',b''):
        settings=stock_renewal.replace(b'installer = nginx\n',installer)
        renewal.write_bytes(settings)
        confirm('repair',b'ignored',b'commit\n',b'first')
        assert renewal.read_bytes()==settings
    renewal.write_bytes(stock_renewal)
    confirm('publish',b'preview',b'no\n',b'preview')
    run('check')
    assert index.read_bytes()==b'first' and hook.stat().st_mode & 0o111 and all(unit_state())
    ops=log.read_text()[len(before):]
    assert 'plugins --authenticators' in ops and 'certonly' not in ops and 'renew ' not in ops,ops
    assert snapshot()==original and not pending.exists()
    p=begin('publish',b'changed')
    assert p.stdout.readline().startswith(b'CAMO_VERIFY ')
    changed=stock_renewal+b'autorenew = False\n'
    renewal.write_bytes(changed)
    out,err=p.communicate(b'commit\n',timeout=5)
    assert p.returncode and not out and renewal.read_bytes()==changed and index.read_bytes()==b'first'
    renewal.write_bytes(stock_renewal)
    key.rename('/etc/letsencrypt/saved.key')
    before=log.read_text()
    run('repair',failure=True)
    assert 'certonly' not in log.read_text()[len(before):] and renewal.read_bytes()==stock_renewal
    run('check')
    sys.exit(0)
Path('fail').touch();run('repair',b'first',True);Path('fail').unlink()
assert not renewal.exists() and pending.read_bytes()==saved
time.sleep(.4)
for path in (renewal,pending):
    p=begin('publish',b'preview')
    assert p.stdout.readline().startswith(b'CAMO_VERIFY ')
    assert not renewal.exists() and pending.read_bytes()==saved
    other=saved.replace(b'webroot',b'foreign')
    path.write_bytes(other)
    out,err=p.communicate(b'commit\n',timeout=5)
    assert p.returncode and not out and path.read_bytes()==other,(out,err)
    assert default.is_symlink() and not conf.exists() and not index.exists()
    if path==renewal: path.unlink()
    else: pending.write_bytes(saved)
    time.sleep(.4)
units[2].unlink();units[3].unlink()
for fail in ['fail-nginx','fail-certbot.timer']:
    Path(fail).touch()
    run('repair',b'first',True)
    Path(fail).unlink()
    assert default.is_symlink() and not conf.exists() and not index.exists()
    assert unit_state()==[False, True, False, False],unit_state()
    assert not renewal.exists()
    time.sleep(.4)
# A graceful reload can leave an old worker holding the previous socket briefly.
time.sleep(.4)
confirm('repair',b'first',b'commit\n',b'first')
assert Path('issued').read_text()=='web.example.org\n'
normal_renewal=renewal.read_text()
assert 'authenticator = webroot' in normal_renewal
assert not default.is_symlink() and stock.is_file()
assert index.read_bytes()==b'first'
assert all(unit_state()),unit_state()
assert 'certonly' in log.read_text() and '--webroot' in log.read_text() and 'certbot.timer' in log.read_text()
assert not Path('/etc/nginx/sites-enabled/default').is_symlink()
saved=log.read_text()
run('check')
run('repair-confirm',failure=True,raw=b'0\n',args=['local-tls'])
run('check',failure=True,trust='missing')
assert all(line.startswith('show ') for line in log.read_text()[len(saved):].splitlines())
run('repair',b'ignored')
assert index.read_bytes()==b'first'
for raw in [b'',b'0\n',b'+1\nx',b'01\nx',b'999999999\n',b'4\nabc',b'7\r\n1234567']:
    run('publish-confirm',failure=True,raw=raw)
run('repair-confirm',failure=True,raw=b'9\nshort')
run('publish-confirm',failure=True,raw=b'0\ncommit\n')
confirm('repair',b'',b'commit\n',b'first')
confirm('repair',b'ignored',b'commit\n',b'first')
confirm('publish',b'second',b'commit\n',b'second')
assert index.read_bytes()==b'second'
hook=Path('/etc/letsencrypt/renewal-hooks/deploy/xkit-node-camo')
assert hook.stat().st_mode & 0o111
saved=conf.read_bytes(),hook.read_bytes()
for reply in (b'no\n',b'commit',b'commit\r\n',b'signal',b'timeout'):
    units[0].unlink();units[3].unlink()
    confirm('publish',b'tentative',reply,b'tentative')
    assert renewal.read_text()==normal_renewal
    assert unit_state()==[False,True,True,False],unit_state()
    assert index.read_bytes()==b'second' and saved==(conf.read_bytes(),hook.read_bytes())
    run('check')
    units[0].touch();units[3].touch()
Path('fail-reload').touch()
run('publish',b'failed-reload',True)
assert not Path('fail-reload').exists()
assert index.read_bytes()==b'second' and saved==(conf.read_bytes(),hook.read_bytes())
run('publish',b'bad-tls',True,trust='missing')
assert index.read_bytes()==b'second' and saved==(conf.read_bytes(),hook.read_bytes())
run('check')
index.unlink()
run('repair',b'fallback')
assert index.read_bytes()==b'fallback'
run('check')
# Renewal reload is scoped to the exact lineage, not every certificate on the node.
for name,expected in [('other.example.org',False),('web.example.org',True)]:
    before=log.read_text()
    subprocess.run([str(hook)],env=dict(os.environ,RENEWED_LINEAGE='/etc/letsencrypt/live/'+name),check=True)
    assert ('reload nginx' in log.read_text()[len(before):])==expected
for bad in (site/'nested.css', Path('/var/www/xkit-node-acme/.well-known/acme-challenge')):
    if bad.exists():bad.rename(bad.with_suffix('.save'))
    bad.symlink_to('/run')
    before=log.read_text()
    run('repair',b'unsafe',True)
    assert 'certonly' not in log.read_text()[len(before):]
    bad.unlink()
    if bad.with_suffix('.save').exists():bad.with_suffix('.save').rename(bad)
main=Path('/etc/nginx/nginx.conf')
normal=main.read_text()
main.write_text(normal.replace('access_log off;', 'access_log off; server { listen 8888; }'))
before=log.read_text()
run('publish',b'unsafe',True)
assert 'reload' not in log.read_text()[len(before):] and 'certonly' not in log.read_text()[len(before):]
assert index.read_bytes()==b'fallback'
main.write_text(normal)
def must_refuse():
    before=log.read_text()
    run('repair',b'unsafe',True)
    assert 'certonly' not in log.read_text()[len(before):]
    assert index.read_bytes()==b'fallback'
arc=Path('/etc/letsencrypt/archive/web.example.org')
for leaf in [arc/'cert1.pem',arc/'fullchain1.pem']:
    original=leaf.read_bytes()
    leaf.write_bytes(Path('multi.crt').read_bytes())
    must_refuse()
    assert leaf.read_bytes()==Path('multi.crt').read_bytes()
    leaf.write_bytes(original)
for extra in ['  autorenew = False','\trenew_hook = custom', ' pre_hook = custom',' post_hook = custom',
              '  deploy_hook = custom','manual_auth_hook = custom','allow_subset_of_names = True',
              'server = https://other.example.org','webroot_path = /other,','authenticator = standalone',
              'installer = nginx','unknown_key = 123']:
    renewal.write_text(normal_renewal.replace('[[webroot_map]]',extra+'\n[[webroot_map]]'))
    must_refuse()
for a,b in [('archive_dir = /etc','archive_dir = /other'),('cert = /etc','cert = /other'),
            ('https://acme-v02','https://other'),('webroot_path = /var','webroot_path = /other')]:
    renewal.write_text(normal_renewal.replace(a,b))
    must_refuse()
renewal.write_text(normal_renewal)
oldconf=conf.read_bytes()
(arc/'fullchain1.pem').unlink()
assert subprocess.run(['nginx','-T'],capture_output=True).returncode
main.write_text(normal.replace('access_log off;', 'access_log off; server { listen 8888; }'))
must_refuse()
assert conf.read_bytes()==oldconf
main.write_text(normal)
Path('fail').touch()
before=log.read_text()
run('repair',failure=True)
issued=log.read_text()[len(before):]
assert 'certonly' in issued and 'reload' not in issued and 'stop' not in issued,issued
assert renewal.read_text()==normal_renewal and (live/'fullchain.pem').is_symlink()
assert conf.read_bytes()==oldconf and not (arc/'fullchain1.pem').exists()
run('check')  # The old workers must still be serving HTTPS from memory.
Path('fail').unlink()
for lost in ('target','links','all'):
    import shutil
    if lost=='links': shutil.rmtree(live)
    if lost=='all':
        shutil.rmtree(live);shutil.rmtree(arc);renewal.unlink()
    before=log.read_text()
    run('repair')
    ops=log.read_text()[len(before):]
    assert 'certonly' in ops and 'reload' not in ops.split('certonly')[0] and 'stop' not in ops,ops
    assert conf.read_bytes()==oldconf and index.read_bytes()==b'fallback'
    run('check')
renewal.write_text('[renewalparams]\nauthenticator = nginx\n')
before=log.read_text()
run('repair',b'unsafe',True)
assert 'certonly' not in log.read_text()[len(before):] and 'nginx' in renewal.read_text()
assert not Path('orphan').exists() and not mask.is_symlink()


PY
`
