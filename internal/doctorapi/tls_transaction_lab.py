
# Appended only to the isolated, synthetic Certbot fixture.
assert os.getpid() == 1 and os.geteuid() == 0 and Path.cwd() == Path('/run')
import fcntl
import json
import shutil
import signal
import time

# The worker must not find distribution service clients if a double disappears.
assert os.environ['PATH'] == '/run/bin' and not shutil.which('busctl')
assert not any(k.startswith('DBUS_') for k in os.environ)
assert not any(Path(p).exists() for p in ('/run/dbus/system_bus_socket', '/run/systemd/private'))
for tool in ('openssl', 'cat', 'ln', 'mkdir', 'rm', 'touch'):
    (Path('bin') / tool).symlink_to('/usr/bin/' + tool)
Path('bin/nginx').symlink_to('/usr/sbin/nginx')
shutil.copyfile('ca.pem', '/etc/ssl/certs/ca-certificates.crt')
site = Path('/etc/nginx/conf.d/xkit-panel.conf')
Path('/var/www/camo/index.html').write_text('known-site')
original = f'''server {{ listen 80; listen [::]:80; server_name {domain}; root /var/www/camo;
location / {{ try_files $uri /index.html; }} }}
server {{ listen 127.0.0.1:8081; listen 127.0.0.1:8443 ssl; listen 127.0.0.1:443 ssl;
server_name {domain}; root /var/www/camo; ssl_certificate {live}/fullchain.pem; ssl_certificate_key {live}/privkey.pem; }}
server {{ listen 127.0.0.1:8080; location = /api/health {{ return 200 '{{"panel":"ok","domain":"{domain}"}}'; }} }}
'''
location = 'location /.well-known/acme-challenge/ { root /var/www/xkit-acme; default_type text/plain; }\n'
target = original.replace('location / {', location+'location / {')
site.write_text(original)
link = Path('/etc/systemd/system/timers.target.wants/certbot.timer')
link.parent.mkdir(parents=True)
timer_unit = Path('/usr/lib/systemd/system/certbot.timer')
invocation = Path('invocation')
executable('systemctl', '''
case "$*" in
 'show --all -p LoadState,FragmentPath,DropInPaths,NeedDaemonReload certbot.'*)
   echo LoadState=loaded; echo FragmentPath=/usr/lib/systemd/system/$5;echo DropInPaths=;echo NeedDaemonReload=no;;
 'is-enabled certbot.timer') if [ -e masked ]; then echo masked;exit 1;fi; if [ -e disabled ]; then echo disabled; exit 1;fi;echo enabled;;
 'is-active certbot.timer')
     if [ -e inactive ]; then echo inactive; exit 3;fi;echo active;;
 'show -p NextElapseUSecRealtime --value certbot.timer') echo 'Fri 2099-12-25 03:01:14 UTC';;
 'show -p InvocationID --value certbot.timer') cat invocation;;
 'show -p ActiveEnterTimestampMonotonic --value certbot.timer') cat enter;;
 'enable certbot.timer') ln -s /usr/lib/systemd/system/certbot.timer /etc/systemd/system/timers.target.wants/certbot.timer || exit 1; rm -f disabled;;
 'start certbot.timer')
     if [ -e crash ]; then kill -KILL "$PPID";exit 1;fi
     if [ -e timer-error ]; then exit 1;fi
     rm -f inactive
     if [ -e operator-start ];then echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb > invocation;else echo 0123456789abcdef0123456789abcdef > invocation;fi
     if [ -e operator-restart ];then echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb > invocation;fi
     /usr/bin/python3 -IB -c 'import time;print(time.monotonic_ns()//1000)' >enter
     if [ -e edit ]; then echo '# operator change' >> /etc/letsencrypt/renewal-hooks/deploy/xkit-panel-nginx; exit 1;fi
     test ! -e lost-response;;
 'disable certbot.timer') rm -f /etc/systemd/system/timers.target.wants/certbot.timer;touch disabled;;
 'daemon-reload')
     echo reload >> reloads
     if [ -e reload-error ];then rm reload-error;exit 1;fi
     if [ -e reload-broken ];then exit 1;fi
     if [ -L /etc/systemd/system/timers.target.wants/certbot.timer ];then rm -f disabled;else touch disabled;fi;;
 'stop certbot.timer')
     touch stopped-by-name
     exit 1;;
 'reload nginx') if [ -f ignore-reload ]; then rm ignore-reload;exit 0;fi
     nginx -s reload || exit 1; if [ -f fail-reload ]; then rm fail-reload;exit 1;fi;;
 *) exit 1;;
esac
''')
bus = Path('bin/busctl')
bus_log = Path('bus-log')
# No stop path is safe, even when the bus offers invocation-scoped methods.
bus.write_text("#!/bin/sh\necho unexpected >> bus-log\nexit 1\n")
bus.chmod(0o755)
assert shutil.which('busctl') == '/run/bin/busctl' and shutil.which('systemctl') == '/run/bin/systemctl'
subprocess.run(['nginx'],check=True)
hook = hooks / 'deploy/xkit-panel-nginx'
state = Path('/var/lib/xkit-tls/pending.json')
conf.chmod(0o600)
accounts = le / 'accounts'
prod = accounts / 'acme-v02.api.letsencrypt.org'
prod.mkdir(parents=True)
(prod / 'sentinel').write_text('fixture')
client = Path('bin/certbot')
client.write_text('''#!/bin/sh
cd /etc/letsencrypt/accounts || exit 1
mkdir -p acme-staging-v02.api.letsencrypt.org/directory || exit 1
echo fixture > acme-staging-v02.api.letsencrypt.org/directory/staging-key || exit 1
[ ! -e acme-v02.api.letsencrypt.org/sentinel ] || touch /run/production-visible
cd /run
''' + client.read_text())

def call(verb, plan=None, ok=True, script=worker, **extra):
    body = dict(old=original, new=target)
    body.update(extra)
    if plan:
        body['stamp'] = plan
    cmd = ['/usr/bin/python3','-IB','-c',script,verb,domain]
    p = confirmed_run(cmd, json.dumps(body)) if verb == 'migrate' else subprocess.run(cmd,input=json.dumps(body),text=True,capture_output=True,timeout=22)
    line = p.stdout.strip()
    assert (not p.returncode and line.startswith('ok:')) == ok, (verb,line,p.returncode,p.stderr[:100])
    if ok:
        return line[3:]
    assert 'sensitive' not in line and not p.stderr
    return line


def preview():
    result=call('plan').split(':')
    assert len(result)==2 and len(result[0])==64
    return result[0]


def pristine():
    assert site.read_text()==original and conf.read_text()==standalone
    assert not hook.exists() and not state.exists() and not web.exists()

stamp=preview()
assert stamp==preview() and not actions.exists()
pristine()
print('PASS read-only consent',flush=True)
with (le / '.certbot.lock').open('ab') as lock:
    fcntl.lockf(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert 'блокировк' in call('migrate',stamp,ok=False)
    pristine()
conf.write_text(standalone+'# edit after consent\n')
assert 'изменил' in call('migrate',stamp,ok=False)
assert not actions.exists()
conf.write_text(standalone)
pristine()
print('PASS Certbot contention and stale consent',flush=True)

def inject(function, code):
    pos = worker.index('\n', worker.index('def ' + function + '('))
    return worker[:pos] + '\n    ' + code + worker[pos:]

accepted = []
for name, edit in [('timer', "Path('inactive').touch(); Path('disabled').touch()"),
                   ('renewal', "CONF.write_bytes(CONF.read_bytes() + b'# operator')"),
                   ('hook', "HOOK.write_bytes(SCRIPT); HOOK.chmod(0o755)"),
                   ('directory', 'CHALLENGE.mkdir(parents=True)'),
                   ('cli', "(LE / 'cli.ini').write_text('max-log-backups = 0')"),
                   ('flags', "approved['flags'] = (True,) * 5")]:
    script = inject('begin', edit).replace('def mkdir_owned(tx, path):',
        "def mkdir_owned(tx, path):\n    raise Refuse('unapproved action')")
    reason = call('migrate', preview(), ok=False, script=script)
    if 'изменил' not in reason:
        accepted.append((name, reason))
    for path in [Path('inactive'), Path('disabled'), hook, le / 'cli.ini']:
        path.unlink(missing_ok=True)
    if web.exists():
        shutil.rmtree(web)
    conf.write_text(standalone)
    pristine()
assert not accepted and not actions.exists(), accepted
print('PASS stamp rechecked at transaction boundary', flush=True)

# Insert a competing writer after the final check, at the actual syscall.
race_worker = r'''
import ctypes
real_replace, real_lib = os.replace, ctypes.CDLL
def intervene(src, dst):
    if os.fsdecode(dst) != str(SITE) or Path('raced').exists():
        return False
    restoring = os.fsdecode(src).endswith('-restore')
    if restoring != Path('restore-race').exists():
        return False
    Path('raced').touch()
    SITE.write_bytes(SITE.read_bytes() + b'# operator race\n')
    return True
def replace(src, dst):
    intervene(src, dst)
    real_replace(src, dst)
class Library:
    def __init__(self, *args, **kwargs):
        self.lib = real_lib(*args, **kwargs)
    def __getattr__(self, key):
        return getattr(self.lib, key)
    def renameat2(self, a, src, b, dst, flags):
        changed = intervene(src, dst)
        rc = self.lib.renameat2(a, src, b, dst, flags)
        if changed and not rc and Path('swap-crash').exists():
            os.kill(os.getpid(), signal.SIGKILL)
        return rc
os.replace, ctypes.CDLL = replace, Library
'''
script = worker.replace('def execute_migration(req):', race_worker + '\ndef execute_migration(req):')
for restoring in (False, True):
    for interrupted in (False, True):
        if restoring:
            Path('restore-race').touch()
            Path('fail-reload').touch()
        if interrupted:
            Path('swap-crash').touch()
        reason = call('migrate', preview(), ok=False, script=script)
        assert Path('raced').exists(), 'writer not reached'
        if interrupted:
            assert not reason and state.exists()
            reason = call('recover', ok=False)
        assert site.read_text() == (target if restoring else original) + '# operator race\n', 'foreign edit overwritten'
        assert 'резерв' in reason and state.exists() and not actions.exists()
        assert (state.parent / json.loads(state.read_bytes())['id'] / 'site').read_text() == original
        for path in [state, Path('raced'), Path('restore-race'), Path('swap-crash')]:
            path.unlink(missing_ok=True)
        site.write_text(original)
        if restoring:
            subprocess.run(['nginx', '-s', 'reload'], check=True)
        pristine()
        print('PASS concurrent nginx edit; rollback, crash:', restoring, interrupted, flush=True)
for broken in (target.replace(location,''),target.replace('listen 80;', 'listen 18080;').replace('listen [::]:80;', 'listen [::]:18080;')):
    bad=call('plan',new=broken).split(':')[0]
    result=call('migrate',bad,ok=False,new=broken)
    assert 'nginx' in result and not actions.exists(), result
    pristine()
print('PASS wrong challenge response and missing TCP 80',flush=True)
# A 200 on the existing HTTP-01 path does not prove a new 8081 bind was loaded.
site.write_text(target)
subprocess.run(['nginx','-s','reload'],check=True)
time.sleep(.4)
changed=target.replace('8081;', '8081 bind;')
Path('ignore-reload').touch()
proof=call('plan',old=target,new=changed).split(':')[0]
reason=call('migrate',proof,ok=False,old=target,new=changed)
assert 'nginx' in reason and not actions.exists() and site.read_text()==target
site.write_text(original)
subprocess.run(['nginx','-s','reload'],check=True)
time.sleep(.4)
pristine()
print('PASS ignored reload rolled back before ACME',flush=True)
for path in ('fail-reload','fail'):
    Path(path).touch()
    reason=call('migrate',preview(),ok=False)
    assert ('перечитать' if path=='fail-reload' else 'staging') in reason, reason
    Path(path).unlink(missing_ok=True)
    pristine()
    if path=='fail':assert actions.exists()
assert list(accounts.iterdir()) == [prod], 'staging wrote into real accounts'
assert not Path('production-visible').exists(), 'production account exposed to staging'
assert not list(state.parent.rglob('staging-key')), 'staging credentials left in backup'
assert (prod / 'sentinel').read_text() == 'fixture'
print('PASS reload and staging rollback; ephemeral accounts',flush=True)
for flag in ('disabled','inactive','timer-error'):Path(flag).touch()
call('migrate',preview(),ok=False)
assert Path('disabled').exists() and Path('inactive').exists()
pristine()
Path('timer-error').unlink()

# Interpose at publication, including the old direct symlink syscall.
publish_race = r'''
import ctypes
real_symlink, real_lib = os.symlink, ctypes.CDLL
def published():
    if Path('kill-published').exists():
        os.kill(os.getpid(), signal.SIGKILL)
    other = TIMER_LINK.with_name('operator')
    real_symlink(TIMER_UNIT, other)
    Path('other').write_text(str(other.lstat().st_ino))
    os.replace(other, TIMER_LINK)
def symlink(src, dst, *args, **kw):
    real_symlink(src, dst, *args, **kw)
    if Path(dst) == TIMER_LINK:
        published()
class Library:
    def __init__(self, *args, **kwargs):
        self.lib = real_lib(*args, **kwargs)
    def renameat2(self, a, src, b, dst, flags):
        publishing = os.fsdecode(dst) == str(TIMER_LINK)
        if publishing:
            path = Path(os.fsdecode(src))
            s = path.lstat()
            assert flags == 1 and not path.parent.name.endswith('.wants')
            assert s.st_dev == TIMER_LINK.parent.stat().st_dev and os.readlink(path) == str(TIMER_UNIT)
            pending = json.loads(PENDING.read_bytes())
            assert pending['timer_stage'] == [s.st_dev, s.st_ino, s.st_ctime_ns, str(TIMER_UNIT)]
            if Path('kill-stage').exists():
                os.kill(os.getpid(), signal.SIGKILL)
            if Path('race-before').exists():
                published()
        rc = self.lib.renameat2(a, src, b, dst, flags)
        if publishing and not rc:
            published()
        return rc
os.symlink, ctypes.CDLL = symlink, Library
'''
publish_worker = worker.replace('def activate_timer(tx):', publish_race + '\ndef activate_timer(tx):')
for flag in ('race-after', 'race-before'):
    Path(flag).touch()
    Path('timer-error').touch()
    reason = call('migrate', preview(), ok=False, script=publish_worker)
    assert Path('other').exists() and link.is_symlink() and link.lstat().st_ino == int(Path('other').read_text()), flag
    assert 'резерв' in reason and 'резерв' in call('recover', ok=False) and state.exists()
    assert link.lstat().st_ino == int(Path('other').read_text()) and Path('inactive').exists()
    for path in (link, state, Path(flag), Path('other'), Path('timer-error')):
        path.unlink()
    Path('disabled').touch()
    pristine()
    print('PASS foreign timer enable:', flag, flush=True)

reloads = Path('reloads')
for flag in ('reload-error', 'reload-broken', 'kill-published', 'kill-reload', 'kill-stage'):
    reloads.unlink(missing_ok=True)
    Path(flag).touch()
    if flag.startswith('kill-'):
        script = inject('units', "if args == ('daemon-reload',): os.kill(os.getpid(), signal.SIGKILL)") if flag == 'kill-reload' else publish_worker
        p = confirmed_run(['/usr/bin/python3','-IB','-c',script,'prepare',domain], json.dumps(dict(stamp=preview(),old=original,new=target)))
        assert p.returncode == -signal.SIGKILL and state.exists() and not reloads.exists(), flag
        assert link.is_symlink() == (flag != 'kill-stage') and Path('disabled').exists()
        if flag == 'kill-reload':
            s = link.lstat()
            assert json.loads(state.read_bytes())['result'] == [[s.st_dev, s.st_ino, s.st_ctime_ns, str(timer_unit)], None]
        Path(flag).unlink()
        call('recover')
    else:
        reason = call('migrate', preview(), ok=False)
        assert not link.is_symlink() and reloads.read_text().splitlines() == ['reload'] * 2, flag
        if flag == 'reload-broken':
            assert 'резерв' in reason and state.exists()
            Path(flag).unlink()
            call('recover')
            assert reloads.read_text().splitlines() == ['reload'] * 3
    assert not link.is_symlink() and Path('inactive').exists() and Path('disabled').exists()
    assert not list(link.parent.parent.rglob('.xkit-*'))
    pristine()
    print('PASS timer publication rollback:', flag, flush=True)

def crash(confirmed):
    script = worker
    if confirmed:
        script = script.replace('        activate_timer(tx)\n',
            '        activate_timer(tx)\n        os.kill(os.getpid(), signal.SIGKILL)\n')
    else:
        Path('crash').touch()
    p = confirmed_run(['/usr/bin/python3','-IB','-c',script,'prepare',domain],json.dumps({'stamp':preview(),'old':original,'new':target}))
    assert p.returncode==-signal.SIGKILL and state.is_file() and hook.exists() and conf.read_text()==webroot, p.stdout
    assert site.read_text()==target and state.stat().st_mode & 0o777 == 0o600
    assert Path('inactive').exists() != confirmed and link.is_symlink()
    Path('crash').unlink(missing_ok=True)

# Even an InvocationID observed inside the start interval is not a receipt.
# Give the operator the last start, then refuse the final commit via EOF.
for mode in ('start', 'restart'):
    Path('operator-' + mode).touch()
    body = json.dumps(dict(stamp=preview(), old=original, new=target)) + '\n'
    p = subprocess.run(['/usr/bin/python3','-IB','-c',worker,'prepare',domain],
                       input=body,text=True,capture_output=True,timeout=22)
    assert p.returncode == 1 and p.stdout.startswith('prepared:') and 'резерв' in p.stdout, mode
    assert 'certbot.timer' in p.stdout.splitlines()[-1], mode
    assert invocation.read_text().strip() == 'b'*32 and not Path('inactive').exists()
    assert not bus_log.exists() and not Path('stopped-by-name').exists()
    assert state.exists() and link.is_symlink() and not hook.exists()
    assert site.read_text() == original and conf.read_text() == standalone
    assert 'резерв' in call('recover',ok=False) and not Path('inactive').exists()
    Path('operator-' + mode).unlink()
    Path('inactive').touch()  # only the operator may stop the ambiguous invocation
    call('recover')
    assert not link.is_symlink() and Path('disabled').exists()
    pristine()
    print('PASS concurrent operator ' + mode + ' during start; no Stop on veto or recovery',flush=True)

# Inject at the final syscall, not just before invoking recovery. The same
# interposer catches an unsafe unlink and a replacement at the archive move.
retire_race = r'''
import ctypes
lib = ctypes.CDLL
def intervene(name):
    path = Path(name)
    if path.parent != TIMER_LINK.parent.parent or not path.name.endswith('-restore'):
        return
    if Path('kill-retire').exists():
        os.kill(os.getpid(), signal.SIGKILL)
    if not Path('swapped').exists() and not Path('kill-archived').exists():
        other = path.with_name('operator')
        other.symlink_to(TIMER_UNIT)
        Path('swapped').write_text(str(other.lstat().st_ino))
        os.replace(other, path)
class Interpose:
    def __init__(self,*args,**kw): self.lib = lib(*args,**kw)
    def renameat2(self,a,src,b,dst,flags):
        intervene(os.fsdecode(src))
        rc = self.lib.renameat2(a,src,b,dst,flags)
        if not rc and Path('kill-archived').exists() and os.fsdecode(src).endswith('-restore'):
            os.kill(os.getpid(),signal.SIGKILL)
        return rc
def audit(event,args):
    if event == 'os.remove': intervene(os.fsdecode(args[0]))
sys.addaudithook(audit)
ctypes.CDLL = Interpose
'''
retire_worker = worker.replace('def restore_timer(tx):', retire_race + '\ndef restore_timer(tx):')
for conflict in ('none', 'before-journal', 'foreign', 'new-live', 'no-intent', 'no-receipt',
                 'at-move', 'at-recovery', 'after-move', 'changed-archive'):
    Path('timer-error').touch()
    body = json.dumps(dict(stamp=preview(),old=original,new=target))+'\n'
    if conflict == 'before-journal':
        script = inject('journal', "if 'retired' in tx: os.kill(os.getpid(),signal.SIGKILL)")
    else:
        script = retire_worker
        if conflict in ('after-move', 'changed-archive'):
            Path('kill-archived').touch()
        elif conflict != 'at-move':
            Path('kill-retire').touch()
    p = subprocess.run(['/usr/bin/python3','-IB','-c',script,'prepare',domain],input=body,text=True,capture_output=True,timeout=22)
    assert p.returncode == (1 if conflict == 'at-move' else -signal.SIGKILL) and state.exists() and not link.is_symlink(), conflict
    Path('kill-retire').unlink(missing_ok=True)
    Path('kill-archived').unlink(missing_ok=True)
    Path('timer-error').unlink()
    tx = json.loads(state.read_bytes())
    retired = link.parent.parent / ('.xkit-' + tx['id'] + '-restore')
    saved_link = Path('/etc/systemd/.xkit-tls-retired') / retired.name
    s = (saved_link if conflict in ('after-move', 'changed-archive') else retired).lstat()
    if conflict != 'at-move':
        assert tx['removing'] and tx['result'][0][:2] == [s.st_dev, s.st_ino]
    if conflict == 'at-recovery':
        assert 'резерв' in call('recover',ok=False,script=retire_worker)
    if conflict in ('at-move', 'at-recovery'):
        assert retired.lstat().st_ino == int(Path('swapped').read_text())
        Path('swapped').unlink()
    if conflict == 'foreign':
        replacement = link.parent.parent / 'replacement'
        replacement.symlink_to(timer_unit)
        os.replace(replacement, retired)
    elif conflict == 'new-live':
        link.symlink_to(timer_unit)
    elif conflict in ('no-intent', 'no-receipt'):
        del tx['removing' if conflict == 'no-intent' else 'result']
        state.write_text(json.dumps(tx))
    assert ('retired' in tx) == (conflict != 'before-journal')
    if conflict == 'changed-archive':
        replacement = saved_link.with_name('operator')
        replacement.symlink_to(timer_unit)
        inode = replacement.lstat().st_ino
        os.replace(replacement, saved_link)
        for _ in range(2):
            assert 'резерв' in call('recover',ok=False) and state.exists()
            assert saved_link.lstat().st_ino == inode and not retired.is_symlink()
        state.unlink()
        Path('disabled').touch()
    elif conflict in ('none', 'before-journal', 'after-move'):
        count = actions.read_bytes()
        call('recover')
        assert not retired.is_symlink() and not link.is_symlink() and Path('disabled').exists()
        assert saved_link.lstat().st_ino == s.st_ino and saved_link.parent.stat().st_mode & 0o777 == 0o700
        assert actions.read_bytes() == count
    else:
        inode = retired.lstat().st_ino
        for _ in range(2):
            assert 'резерв' in call('recover',ok=False) and state.exists()
            assert retired.lstat().st_ino == inode and link.is_symlink() == (conflict == 'new-live')
        state.unlink()
        retired.unlink()
        link.unlink(missing_ok=True)
        Path('disabled').touch()
    pristine()
    print('PASS interrupted link removal:',conflict,flush=True)

crash(True)
journal = json.loads(state.read_bytes())
saved = state.parent / journal['id']
assert saved.stat().st_mode & 0o777 == 0o700 and (saved/'certbot').read_text() == standalone
assert (saved/'site').read_text() == original and (saved/'site').stat().st_mode & 0o777 == 0o600
assert 'прервана' in call('plan',ok=False)
count = actions.read_bytes()
assert 'резерв' in call('recover',ok=False) and not Path('inactive').exists()
assert state.exists() and site.read_text()==original and conf.read_text()==standalone
assert not bus_log.exists() and not Path('stopped-by-name').exists()
Path('inactive').touch()
call('recover')
assert actions.read_bytes()==count and Path('disabled').exists()
pristine()
print('PASS SIGKILL after Certbot, hook and timer: recovered without new ACME request',flush=True)

def timer_snapshot():
    st = link.lstat()  # readlink may update atime, not identity or ctime
    return st.st_dev, st.st_ino, st.st_ctime_ns, os.readlink(link), invocation.read_text(), actions.read_bytes()

# Only compensate the missing half of an existing schedule.
link.symlink_to(timer_unit)
Path('disabled').unlink()
original_link = timer_snapshot()[:4]
crash(True)
assert 'резерв' in call('recover',ok=False)
assert timer_snapshot()[:4] == original_link and not Path('inactive').exists()
Path('inactive').touch()
call('recover')
assert timer_snapshot()[:4] == original_link and not Path('disabled').exists()
link.unlink()
Path('disabled').touch()
Path('inactive').unlink()
crash(True)
call('recover')
assert not bus_log.exists() and not Path('inactive').exists() and Path('disabled').exists() and not link.is_symlink()
Path('inactive').touch()
pristine()
print('PASS pre-existing timer link and invocation preserved independently', flush=True)

for race in ('intent', 'restart', 'reenable', 'lost-response'):
    if race == 'lost-response':
        Path(race).touch()
        assert 'резерв' in call('migrate', preview(), ok=False)
        Path(race).unlink()
    else:
        crash(race != 'intent')
    if race in ('intent', 'restart'):
        Path('inactive').unlink(missing_ok=True)
        invocation.write_text('b'*32)
    if race == 'reenable':
        link.unlink()
        link.symlink_to(timer_unit)
    before = timer_snapshot()
    assert 'резерв' in call('recover', ok=False), race
    assert not Path('inactive').exists() and not Path('disabled').exists(), race
    assert timer_snapshot() == before
    assert state.exists() and (state.parent / json.loads(state.read_bytes())['id'] / 'certbot').read_text() == standalone
    # Operator resolves this conflict in the disposable fixture only.
    state.unlink()
    link.unlink()
    Path('inactive').touch()
    Path('disabled').touch()
    pristine()
    print('PASS manual timer recovery:', race, flush=True)

# Swap out the symlink at the removal syscall, not merely before recovery.
crash(False)
unlink_race = r'''
import ctypes
real_unlink, real_lib = os.unlink, ctypes.CDLL
def intervene(path):
    if os.fsdecode(path) == str(TIMER_LINK) and not Path('link-raced').exists():
        new = TIMER_LINK.with_name('operator')
        new.symlink_to(TIMER_UNIT)
        Path('link-raced').write_text(str(new.lstat().st_ino))
        os.replace(new, TIMER_LINK)
def unlink(path, **kw):
    intervene(path)
    real_unlink(path, **kw)
class Library:
    def __init__(self, *args, **kwargs):
        self.lib = real_lib(*args, **kwargs)
    def renameat2(self, a, src, b, dst, flags):
        intervene(src)
        return self.lib.renameat2(a, src, b, dst, flags)
os.unlink, ctypes.CDLL = unlink, Library
'''
script = worker.replace('def restore_timer(tx):', unlink_race + '\ndef restore_timer(tx):')
assert 'резерв' in call('recover', ok=False, script=script) and state.exists()
assert link.lstat().st_ino == int(Path('link-raced').read_text()) and not Path('disabled').exists()
state.unlink()
link.unlink()
Path('disabled').touch()
pristine()
print('PASS concurrent timer link replacement', flush=True)
call('migrate',preview())
assert site.read_text()==target and conf.read_text()==webroot and hook.exists() and not state.exists()
assert not Path('inactive').exists() and not Path('disabled').exists()
assert json.loads((saved/'original.json').read_bytes())['timer']==['disabled','inactive']
assert conf.stat().st_mode & 0o777 == 0o600
assert '00000'==call('plan',old=target).split(':')[1]
# The hook and certificate survived confirmation, no re-offer is needed.
prev=conf.read_bytes()
assert hook.stat().st_mode & 0o777==0o755
certfile=archive/'privkey1.pem'
assert certfile.read_bytes()==key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption())
assert (archive/'cert1.pem').read_bytes()==leaf
Path('inactive').touch()
Path('disabled').touch()
link.unlink()
Path('masked').touch()
call('plan',old=target,ok=False)
Path('masked').unlink()
# Reset only disposable fixture data. An intervening edit must survive recovery.
hook.unlink()
conf.write_text(standalone)
site.write_text(original)
subprocess.run(['nginx','-s','reload'],check=True)
Path('edit').touch()
assert 'резерв' in call('migrate',preview(),ok=False)
assert state.exists() and hook.read_text().endswith('# operator change\n')
assert conf.read_text()==standalone and site.read_text()==original, 'compensation stopped at foreign hook'
print('PASS foreign hook preserved, independent writes reverted')
assert not bus_log.exists() and not Path('stopped-by-name').exists()
print('PASS migration and recovery')