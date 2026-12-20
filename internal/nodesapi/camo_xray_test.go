package nodesapi

import (
	_ "embed"
	"strconv"
	"testing"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

//go:embed camo_xray.py
var camoXrayTestScript string

// Exercise the actual embedded worker against files in t.TempDir, never host
// systemd, /proc, Xray or the network. The inbound comes from the provisioner.
func camoXrayUnit(t *testing.T, tr tunnel.Transport, test string) {
	t.Helper()
	p := tunnel.Params{Transport: tr, Port: 443, MTU: 1320, UUID: "11111111-2222-4333-8444-555555555555",
		Path: "/edge/example", ShortID: "ab123456", PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	inbound, err := p.NodeInboundJSON()
	if err != nil {
		t.Fatal(err)
	}
	camoWebUnit(t, `
import json
root.chmod(0o700)
exec(`+strconv.Quote(camoXrayTestScript)+`, env)
def prepare(*args):
    global operation
    import base64
    operation = base64.b32encode(os.urandom(16)).decode().rstrip('=')
    return env['prepare_reality'](*args, operation)
ib = json.loads(`+strconv.Quote(inbound)+`)
network = ib['streamSettings']['network']
domain = 'node.example.org'
cfg = {'inbounds':[ib], 'log':{'loglevel':'warning'},
       'dns':{'queryStrategy':'UseIPv4','servers':['1.1.1.1','8.8.8.8']},
       'outbounds':[{'protocol':'freedom','tag':'direct','settings':{'domainStrategy':'UseIPv4'}},
                    {'protocol':'blackhole','tag':'blackhole'}],
       'routing':{'domainStrategy':'AsIs','rules':[{'type':'field','port':'0-65535','outboundTag':'direct'}]}}
old = json.dumps(cfg, indent=2).encode() + b'\n'
new = old.replace(b'"1.1.1.1:443"', b'"127.0.0.1:8443"').replace(b'"cloudflare-dns.com"', b'"cloudflare-dns.com", "node.example.org"')
def sha(data): return hashlib.sha256(data).hexdigest()
path, binary = root/'config.json', root/'xray'
path.write_bytes(old)
path.chmod(0o640)
binary.touch(mode=0o755)
argv = [str(binary),'run','-config',str(path)]
unit = '{ path=' + str(binary) + ' ; argv[]=' + ' '.join(argv) + ' ; ignore_errors=no ; pid=42 ; code=(null) ; status=0/0 }'
pid = 42
active = True
restarts = []
validated = []
def start():
    proc = root/str(pid)
    proc.mkdir()
    (proc/'exe').symlink_to(binary)
    (proc/'cmdline').write_bytes(('\0'.join(argv)+'\0').encode())
start()
def safe(p, directory=False):
    assert p == root or root in p.parents
    if directory:
        return p.is_dir() and not p.is_symlink() and not p.stat().st_mode & 0o022
    return p.is_file() and not p.is_symlink() and p.stat().st_nlink == 1 and not p.stat().st_mode & 0o022
def service(*args, cleanup=False, **kwargs):
    global pid
    if args[:2] == ('systemctl','show') and args[-1]=='xray.service':
        state = 'ActiveState=active\nSubState=running' if active else 'ActiveState=failed\nSubState=failed'
        return f'LoadState=loaded\n{state}\nMainPID={pid}\nExecStart={unit}'
    if args[:4] == (str(binary),'run','-test','-config'):
        candidate = Path(args[4])
        assert root in candidate.parents and candidate.suffix=='.json'
        validated.append(candidate.read_bytes())
        return ''
    if args == ('systemctl','restart','xray.service'):
        restarts.append((path.read_bytes(), cleanup))
        pid += 1
        start()
        return ''
    raise AssertionError(args)
env.update(XRAY_CONFIG=path, XRAY_BIN=binary, XRAY_PROC=root, run=service, trusted=safe)
`+test)
}

func TestCamoXrayRefusesForeign(t *testing.T) {
	camoXrayUnit(t, tunnel.TCPReality, `
def refuse(data, digest=None, net=network, name=domain):
    path.write_bytes(data)
    before = path.stat()
    try:
        with ExitStack() as undo: prepare(name, net, digest or sha(data), undo)
    except CamoError as e:
        assert str(e) in ('конфликт: нестандартная конфигурация REALITY ноды', 'изменилась конфигурация Xray ноды')
    else: raise AssertionError('foreign configuration accepted')
    assert os.path.samestat(before,path.stat()) and path.read_bytes()==data and not restarts and not validated
path.chmod(0o666)
refuse(old)
path.chmod(0o640)
os.link(path,root/'link')
refuse(old)
(root/'link').unlink()
refuse(old, sha(old.rstrip()))
refuse(old, net='xhttp')
refuse(old, name='cloudflare-dns.com')
refuse(new)
refuse(b'{')
refuse(old.replace(b'"port": 443', b'"port": 8443, "port": 443'))
for src, dst in [(b'vless-tunnel',b'other'),(b'0.0.0.0',b'127.0.0.1'),(b'443',b'8443'),
                 (b'"vless"',b'"socks"'),(b'master-tunnel',b'another'),(b'reality"',b'tls"'),
                 (b'1.1.1.1:443',b'127.0.0.1:8443'),(b'"dest":',b'"target":"elsewhere", "dest":'),
                 (b'"cloudflare-dns.com"',b'"cloudflare-dns.com", "other.example.org"'),
                 (b'"ab123456"',b'"ab123456","abcd"'),(b'"xver": 0',b'"xver": 1')]:
    assert src in old
    refuse(old.replace(src,dst,1))
refuse(json.dumps(dict(cfg,inbounds=[ib,ib])).encode())
refuse(json.dumps(dict(cfg,Inbounds=[ib])).encode())
refuse(json.dumps(dict(cfg,outbounds=[{'protocol':'socks'}])).encode())
refuse(json.dumps(dict(cfg,routing={'rules':[]})).encode())
ib['settings']['clients'] *= 2
refuse(json.dumps(cfg).encode())
assert not list(root.glob('.xkit-*'))
`)
}

func TestCamoXrayPreflight(t *testing.T) {
	camoXrayUnit(t, tunnel.TCPReality, `
def refuse(message='не подтверждён штатный запуск Xray ноды'):
    try:
        with ExitStack() as undo: prepare(domain, network, sha(old), undo)
    except CamoError as e: assert str(e)==message, e
    else: raise AssertionError('unsafe Xray accepted')
    assert path.read_bytes()==old and not restarts and not list(root.glob('.xkit-*'))
active = False
refuse()
active = True
stock = unit
for unit in [stock.replace('config.json','config.json.old'),stock.replace(' ; ignore',' -confdir /extra ; ignore'),stock+stock]:
    refuse()
unit = stock
cmd = root/str(pid)/'cmdline'
original = cmd.read_bytes()
cmd.write_bytes(original+b'-confdir\0/extra\0')
refuse()
cmd.write_bytes(original)
assert not validated
def invalid(*args, **kw):
    if args[0]==str(binary): raise CamoError('private output')
    return service(*args, **kw)
env['run'] = invalid
refuse('Xray ноды не принял конфигурацию REALITY')
`)
}

func TestCamoXrayRollback(t *testing.T) {
	camoXrayUnit(t, tunnel.XHTTPReality, `
for fault in ('eof','restart','inactive','failed-rollback'):
    restarts.clear()
    st = path.stat()
    def fail(*args, **kw):
        global active
        out = service(*args, **kw)
        if args[:2]==('systemctl','restart'):
            if fault=='restart' and not kw.get('cleanup'): raise CamoError('private output')
            active = not (fault=='inactive' and not kw.get('cleanup') or fault=='failed-rollback' and kw.get('cleanup'))
        return out
    env['run'] = fail
    try:
        with ExitStack() as undo:
            prepare(domain, network, sha(old), undo)
            assert fault in ('eof','failed-rollback'), fault
            env['cancelled'] = True
            await_commit(sha(b'page'))  # stdin is /dev/null
            raise AssertionError('missing vote accepted')
    except CamoError as e:
        if fault=='eof': assert 'мастер не подтвердил' in str(e), e
        elif fault=='failed-rollback': assert str(e)=='откат Xray ноды не подтверждён', e
        else: assert str(e)=='не удалось применить конфигурацию Xray ноды', e
    env['cancelled'] = False
    assert path.read_bytes()==old and os.path.samestat(st,path.stat()) and path.stat().st_mode==st.st_mode
    assert restarts==[(new,False),(old,True)], fault
    if fault!='failed-rollback': assert not list(root.glob('.xkit-camo-*'))
`)
}

func TestCamoXrayConcurrentEdit(t *testing.T) {
	camoXrayUnit(t, tunnel.TCPReality, `
# The file changes after the last read, at the entry to the exchange syscall.
rename = ctypes.CDLL(None).renameat2
class Race:
    calls = 0
    def renameat2(self,*args):
        if not self.calls: path.write_bytes(b'other writer')
        self.calls += 1
        return rename(*args)
with patch('ctypes.CDLL',return_value=Race()):
    try:
        with ExitStack() as undo: prepare(domain, network, sha(old), undo)
    except CamoError as e: assert str(e)=='изменилась конфигурация Xray ноды'
    else: raise AssertionError('change at exchange accepted')
    assert path.read_bytes()==b'other writer' and not restarts
for fault in ('validation','candidate','restart','vote','same-bytes','backup'):
    path.write_bytes(old)
    restarts.clear()
    assert safe(path), (fault, path.stat())
    def interfere(*args, **kw):
        out = service(*args, **kw)
        if args[0]==str(binary):
            if fault=='validation': path.write_bytes(old[:-1]+b' ')
            if fault=='candidate': Path(args[4]).write_bytes(b'unvalidated')
        if args[:2]==('systemctl','restart') and fault=='restart': path.write_bytes(b'changed')
        return out
    env['run'] = interfere
    try:
        with ExitStack() as undo:
            prepare(domain, network, sha(old), undo)
            if fault=='vote': path.write_bytes(new[:-1]+b' ')
            elif fault=='same-bytes':
                replacement = root/'other'
                replacement.write_bytes(new)
                replacement.chmod(0o600)
                replaced = replacement.stat()
                replacement.replace(path)
            elif fault=='backup':
                for backup in root.glob('.xkit-camo-*/config.json'): backup.write_bytes(b'changed')
            else: raise AssertionError('race went undetected: '+fault)
    except CamoError as e:
        if fault in ('validation','candidate'):
            assert str(e)=='изменилась конфигурация Xray ноды' and not restarts, e
        else:
            assert str(e)=='откат Xray ноды не подтверждён' and restarts==[(new,False)], e
    else: raise AssertionError('rollback overwritten a foreign change')
    if fault=='same-bytes': assert os.path.samestat(replaced,path.stat())
    assert path.read_bytes()=={'validation':old[:-1]+b' ', 'candidate':old, 'restart':b'changed', 'vote':new[:-1]+b' '}.get(fault,new)
`)
}

func TestCamoXrayVoteRechecksCandidate(t *testing.T) {
	camoXrayUnit(t, tunnel.TCPReality, `
hook = root/'deploy'
hook.touch()
def nothing(*args, **kwargs): pass
def run(*args, **kw):
    if args[:2] != ('systemctl','enable'): return service(*args, **kw)
def vote(digest):
    assert path.read_bytes()==new
    path.write_bytes(new+b' ')
env.update(TLS_PORT=8443, HOOK=hook, CONF=root/'conf', ACME=root/'acme',
           nginx_owner=lambda managed:(False,set()), lineage=lambda d:'complete',
           unit_state=lambda u:(False,False), restore_unit=nothing, install=nothing,
           exclusive=nothing, activate=nothing, wait_webroot=nothing, issue=nothing,
           check=lambda d:sha(b'page'), run=run, await_commit=vote,
           migration_prepare=lambda d,u:prepare(d,network,sha(old),u))
try: publish(domain,None,None,None,True,True)
except CamoError as e: assert 'откат Xray' in str(e), e
else: raise AssertionError('committed another writer’s config after vote')
assert path.read_bytes()==new+b' ' and restarts==[(new,False)]
assert any(p.read_bytes()==old for p in root.glob('.xkit-camo-*/config.json'))
`)
}

func TestCamoXrayOutcomeBeforeWorker(t *testing.T) {
	camoXrayUnit(t, tunnel.TCPReality, `
www = root/'www'
env.update(SITE=www/'site', CONF=root/'conf', HOOK=root/'hook', ACME=www/'acme',
           read_archive=lambda repair:None, migration_prepare=unexpected)
def read(): return env['reality_outcome'](domain,network,sha(old),'A'*26)
before = set(root.iterdir())
assert read()==old and set(root.iterdir())==before and not restarts
root.chmod(0o770)
try: read()
except CamoError: pass
else: raise AssertionError('untrusted config directory accepted')
finally: root.chmod(0o700)

def busy(directory):
    fd=os.open(directory,os.O_DIRECTORY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError: return True
    finally: os.close(fd)
    return False
class Checked(Exception): pass
def inspect():
    assert busy(root) and busy(www)
    try: read()
    except BlockingIOError: pass
    else: raise AssertionError('read through active worker')
    raise Checked
env['stock_site']=inspect
fd=os.open(root,os.O_DIRECTORY)
fcntl.flock(fd,fcntl.LOCK_EX)
try:
    for action in (read, lambda:main(domain,'repair-confirm','local-tls')):
        try: action()
        except BlockingIOError: pass
        else: raise AssertionError('ignored migration lock')
    assert not www.exists()
finally: os.close(fd)
try: main(domain,'repair-confirm','local-tls')
except Checked: pass
else: raise AssertionError('publication not reached')
www.chmod(0o755)
assert not busy(root) and not busy(www) and read()==old
fd=os.open(www,os.O_DIRECTORY)
fcntl.flock(fd,fcntl.LOCK_EX)
try: read()
except BlockingIOError: pass
else: raise AssertionError('ignored CAMO publication')
finally: os.close(fd)
`)
}

func TestCamoXrayDurableOutcome(t *testing.T) {
	camoXrayUnit(t, tunnel.TCPReality, `
env['SITE']=root/'www'/'site'
env['SITE'].parent.mkdir(mode=0o755)
with ExitStack() as undo:
    commit = prepare(domain,network,sha(old),undo)
    commit()
    undo.pop_all()
assert list(root.glob('.xkit-camo-done-*/config.json')), 'no durable commit evidence'
outcome = env['reality_outcome']
def read(): return outcome(domain, network, sha(old), operation)
def refuse():
    try: read()
    except (CamoError,OSError): pass
    else: raise AssertionError('unconfirmed config accepted')
assert read()==new
lock=os.open(root,os.O_DIRECTORY)
fcntl.flock(lock,fcntl.LOCK_EX)
refuse()
os.close(lock)
path.write_bytes(new+b' ')
refuse()
path.write_bytes(old)
refuse()
operation='B'*26
assert read()==old
with patch('os.lstat',side_effect=OSError('unavailable receipt')):
    refuse()
with ExitStack() as undo:
    prepare(domain,network,sha(old),undo)
    refuse()
assert read()==old
path.write_bytes(new)
refuse()
`)
}

func TestCamoXrayCommit(t *testing.T) {
	for _, tr := range []tunnel.Transport{tunnel.TCPReality, tunnel.XHTTPReality} {
		t.Run(string(tr), func(t *testing.T) {
			camoXrayUnit(t, tr, `
with ExitStack() as undo:
    commit = prepare(domain, network, sha(old), undo)
    digest = commit()
    undo.pop_all()
assert path.read_bytes() == new and digest == sha(new)
assert new in validated and restarts == [(new, False)]
assert not path.stat().st_mode & 0o077
backups = [p for p in root.rglob('*.json') if p != path]
assert len(backups)==1 and backups[0].read_bytes()==old and not backups[0].parent.stat().st_mode & 0o077
`)
		})
	}
}
