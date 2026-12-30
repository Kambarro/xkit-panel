"""Local worker tests; no system services or external resolvers."""
import json
import base64
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
import unittest

root = Path(__file__).resolve().parents[1]
code = root / 'internal/nodesapi'
worker = {'__name__': 'test_worker'}
for name in ['camo_web.py', 'camo_xray.py', 'dns_xray.py']:
    if (code/name).exists():
        exec((code/name).read_text(), worker)


def answer_dns(sock, done):
    with sock:
        while not done.is_set():
            try:
                q, peer = sock.recvfrom(1024)
            except socket.timeout:
                continue
            sock.sendto(q[:2]+b'\x81\x80\0\1\0\1'+bytes(4)+q[12:]+b'\xc0\x0c\0\1\0\1'+bytes(4)+b'\0\4\1\1\1\1',peer)


class DNSXray(unittest.TestCase):
    def test_patch(self):
        self.assertIn('dns_candidate', worker)
        patch = worker['dns_candidate']
        before = b'{"dns":{"queryStrategy":"UseIPv4","servers":["1.1.1.1", "8.8.8.8"]}, "other":12345678901234567890}\n'
        want = ['9.9.9.9']
        old, new = patch(before, want)
        self.assertEqual(old, ['1.1.1.1','8.8.8.8'])
        self.assertEqual(new, before.replace(b'"1.1.1.1", "8.8.8.8"', b'"9.9.9.9"'))
        for bad in [b'"dns":{},', b'"DNS":{},', b'"servers":{},']:
            with self.assertRaises(ValueError):
                patch(b'{' + bad + before[1:], want)
        for bad in [b'"hosts":{},', b'"Servers":[],', b'"servers":[],']:
            with self.assertRaises(ValueError):
                patch(before.replace(b'"servers":',bad+b'"servers":'), want)
        for bad in [[], ['1.1.1.1']*2, ['127.0.0.1'], ['localhost'], ['::1'], ['169.254.169.254'], ['tcp://example.org:53'], ['https://10.0.0.1/dns-query'], ['tls://1.1.1.1'], ['1.1.1.1:123']]:
            with self.assertRaises(ValueError):
                patch(before,bad)


    def test_wire(self):
        self.assertTrue('dns_answer' in worker)
        q = b'\x11\x55\x01\x00\x00\x01' + bytes(6) + b'\7example\3com\0\0\1\0\1'
        reply = q[:2] + b'\x81\x80\0\1\0\1' + bytes(4) + q[12:] + b'\xc0\x0c\0\1\0\1' + bytes(4) + b'\0\4\1\1\1\1'
        worker['dns_answer'](q,reply)
        for bad in [reply[:-1], q, reply.replace(b'example', b'invalid'), reply.replace(b'\x81', b'\x83'), b'\x12'+reply[1:], reply[:-4]+bytes(4)]:
            with self.assertRaises(ValueError):
                worker['dns_answer'](q, bad)


@unittest.skipUnless(os.getenv('XKIT_DNS_TEST_XRAY'), 'isolated network and Xray required')
class Transaction(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.getuid(),0)
        self.assertEqual(os.getenv('TMPDIR'),'/mnt')
        self.assertEqual(socket.if_nameindex(),[(1,'lo')])
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.base = Path(self.dir.name)
        self.cfg = self.base/'config.json'
        shutil.copy(os.environ['XKIT_DNS_TEST_XRAY'], self.base/'xray')
        self.body = {'log': {'loglevel':'warning'},
            'inbounds':[{'tag':'vless-tunnel','listen':'0.0.0.0','port':8443,'protocol':'vless',
                         'settings':{'decryption':'none','clients':[{'id':'11111111-1111-4111-8111-111111111111','email':'master-tunnel'}]},
                         'streamSettings':{'network':'tcp'}}],
            'routing':{'domainStrategy':'AsIs','rules':[{'type':'field','port':'0-65535','outboundTag':'direct'}]},
            'outbounds':[{'tag':'direct','protocol':'freedom','settings':{'domainStrategy':'UseIPv4'}},{'tag':'blackhole','protocol':'blackhole'}]}
        digest = hashlib.sha256(json.dumps(self.body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        self.body['dns'] = {'queryStrategy':'UseIPv4','servers':['1.1.1.1','8.8.8.8']}
        self.old = json.dumps(self.body,indent=2).encode()
        self.cfg.write_bytes(self.old)
        self.cfg.chmod(0o600)
        (self.base/'xray').chmod(0o755)
        self.req: dict = dict(expected=digest, servers=['9.9.9.9'], op='A'*26, guard='')
        self.assertTrue('dns_transaction' in worker)
        sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        sock.bind(('9.9.9.9',53))
        sock.settimeout(.1)
        done = threading.Event()
        thread = threading.Thread(target=answer_dns,args=(sock,done))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(done.set)

    def start(self):
        # Only the service manager is replaced. Run real run -test, exchange,
        # two different processes and /proc ownership checks, not a status stub.
        source = (code/'camo_web.py').read_text().split('if __name__ == "__main__":')[0]
        source += (code/'camo_xray.py').read_text() + (code/'dns_xray.py').read_text().split('if __name__ == "__main__":')[0]
        source += """
XRAY_CONFIG = Path.cwd()/'config.json'
XRAY_BIN = Path.cwd()/'xray'
args = [str(XRAY_BIN),'run','-config',str(XRAY_CONFIG)]
real_run = run
proc = None
def run(*argv, **kw):
    global proc
    if argv[0] != 'systemctl':
        return real_run(*argv, **kw)
    if argv[1] == 'restart':
        if proc:
            proc.terminate()
            proc.wait()
            if Path('stop-after-exchange').is_file():
                # The replacement is visible, but prepare_xray has not returned.
                os._exit(73)
        proc = subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
        time.sleep(.15)
        return ''
    assert argv[1]=='show' and proc.poll() is None
    if 'Description' in argv:
        return 'Xray-core (XKIT Panel)' if Path('master.lock').exists() else 'Xray-core (XKIT Panel node)'
    return 'LoadState=loaded\\nActiveState=active\\nSubState=running\\nMainPID=%d\\nExecStart={ path=%s ; argv[]=%s ; ok }' % (proc.pid,XRAY_BIN,' '.join(args))
run('systemctl','restart')
try:
    if Path('short').exists():
        deadline = time.monotonic()+2
    dns_transaction()
except CamoError:
    sys.exit(1)
finally:
    proc.terminate()
    proc.wait()
"""
        self.p = subprocess.Popen([sys.executable,'-I','-c',source],cwd=self.base,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        self.addCleanup(self.p.communicate, timeout=8)
        self.send(self.req)
        return json.loads(self.p.stdout.readline())

    def send(self,value):
        self.p.stdin.write(json.dumps(value)+'\n')
        self.p.stdin.flush()

    def begin(self):
        info = self.start()
        self.assertEqual(info['previous'],self.body['dns']['servers'])
        self.assertEqual(self.cfg.read_bytes(),self.old)
        self.send('begin')
        self.assertEqual(self.p.stdout.readline().strip(),'applied')
        self.assertEqual(json.loads(self.cfg.read_bytes())['dns']['servers'],self.req['servers'])

    @unittest.skipUnless(os.getenv('XKIT_DNS_HTTP_TEST'), 'set to go test -c ./internal/api binary')
    def test_http_power_loss(self):
        # Private /usr so even the worker's absolute paths and owner checks are real.
        install = (root/'install.sh').read_text()
        body = install.split('cat > "$XRAY_DIR/config.json" << XEOF')[1].split('\nXEOF')[0]
        key = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
        self.cfg.write_text(body.replace('$PRIV',key).replace('$DOMAIN','example.com').replace('$SID','12345678'))
        for name, script in [('systemctl', r'''
import os, signal, subprocess, sys, time
from pathlib import Path
pidfile=Path('pid')
argv=['/usr/local/bin/xray','run','-config','/usr/local/etc/xray/config.json']
if sys.argv[1]=='restart':
    if pidfile.exists():
        os.kill(int(pidfile.read_text()),signal.SIGTERM)
        time.sleep(.15)
    proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    pidfile.write_text(str(proc.pid))
    time.sleep(.2)
    assert proc.poll() is None
elif sys.argv[1]=='show':
    if 'Description' in sys.argv: print('Xray-core (XKIT Panel)')
    else: print('LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=%s\nExecStart={ path=%s ; argv[]=%s ; ok }' % (pidfile.read_text(),argv[0],' '.join(argv)))
else: sys.exit(1)
'''), ('systemd-run', r'''
import sys, subprocess, time
from pathlib import Path
late = Path('pause-on-commit').exists()
p=subprocess.Popen(sys.argv[sys.argv.index('/usr/bin/python3'):],stdout=subprocess.PIPE)
for line in p.stdout:
    if not late and line==b'applied\n':
        p.kill()
        break
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()
    if late and line==b'committed\n':
        # Keep the pipe open after the actual vote until the other save returns.
        Path('vote-complete').touch()
        until = time.monotonic() + 12
        while not Path('save-complete').exists():
            if time.monotonic() >= until:
                sys.exit(1)
            time.sleep(.01)
sys.exit(p.wait())
''')]:
            path = self.base/name
            path.write_text('#!/usr/bin/python3 -I\n'+script)
            path.chmod(0o700)
        try:
            subprocess.run(['unshare','-m','--propagation','private','/usr/bin/python3','-I','-c',r'''
import ctypes, os, shutil, subprocess
from pathlib import Path
os.umask(0o022)
if os.getuid()!=0 or Path.cwd().parent!=Path('/mnt'): raise RuntimeError('not isolated')
Path('usr').mkdir()
subprocess.run(['mount','--bind','/usr','usr'], check=True)
if ctypes.CDLL(None).mount(b'tmpfs',b'/usr',b'tmpfs',0,b'mode=755'):
    raise RuntimeError('private /usr required')
for folder in Path('usr').absolute().iterdir():
    if folder.name!='local': (Path('/usr')/folder.name).symlink_to(folder)
Path('/usr/local/bin').mkdir(parents=True)
Path('/usr/local/etc/xray').mkdir(parents=True)
shutil.copy('xray','/usr/local/bin/xray')
shutil.copy('config.json','/usr/local/etc/xray/config.json')
os.environ['PATH']=os.getcwd()
subprocess.run(['systemctl','restart','xray.service'],check=True)
os.execv(os.environ['XKIT_DNS_HTTP_TEST'],['api.test','-test.run=^TestXrayDNSPowerLossHTTP$','-test.v'])
'''], cwd=self.base, check=True, timeout=60)
        finally:
            if (self.base/'pid').exists():
                os.kill(int((self.base/'pid').read_text()), 15)

    def test_vote(self):
        self.begin()
        self.send('check')
        self.assertEqual(self.p.stdout.readline().strip(),'verified')
        self.send(self.req['op'])
        self.assertEqual(self.p.stdout.readline().strip(),'committed')
        self.assertEqual(self.p.wait(timeout=5),0)
        self.assertEqual(json.loads(self.cfg.read_bytes())['dns']['servers'],self.req['servers'])

    def test_exchange_before_restart(self):
        stop = self.base/'stop-after-exchange'
        stop.touch()
        info = self.start()
        self.send('begin')
        self.assertEqual(self.p.wait(timeout=5), 73)
        stop.unlink()
        self.assertEqual(hashlib.sha256(self.cfg.read_bytes()).hexdigest(), info['candidate'])
        journal = self.base/'.xkit-dns-intent'
        self.assertEqual(len(json.loads(journal.read_bytes())), 5)
        self.req.update(inspect=[self.req['op'], info['old'], info['candidate']], op='', recover=True)
        self.assertEqual(self.start()['outcome'], 'restored')
        self.assertEqual(self.p.wait(timeout=5), 0)
        self.assertEqual(self.cfg.read_bytes(), self.old)
        self.assertFalse(journal.exists())

    def test_final_journal(self):
        # A crash can also happen between committing the backup and unlinking
        # the intent. Reading the result must not remove it; reconciliation must.
        self.begin()
        journal = self.base/'.xkit-dns-intent'
        record = journal.read_bytes()
        assert self.p.stdout is not None
        self.send('check')
        self.assertEqual(self.p.stdout.readline().strip(), 'verified')
        self.send(self.req['op'])
        self.assertEqual(self.p.stdout.readline().strip(), 'committed')
        self.assertEqual(self.p.wait(timeout=5), 0)
        journal.touch(mode=0o600)
        journal.write_bytes(record)
        op, _, old, new, _ = json.loads(record)
        self.req.update(op='', inspect=[op, old, new], recover=False)
        self.assertEqual(self.start()['outcome'], 'committed')
        self.assertEqual(self.p.wait(timeout=5), 0)
        self.assertEqual(journal.read_bytes(), record)
        self.req['recover'] = True
        self.assertEqual(self.start()['outcome'], 'committed')
        self.assertEqual(self.p.wait(timeout=5), 0)
        self.assertFalse(journal.exists())

    def test_disconnect(self):
        self.begin()
        self.p.stdin.close()
        self.assertEqual(self.p.stdout.readline().strip(),'rolled-back')
        self.assertEqual(self.cfg.read_bytes(),self.old)

    def test_conflict(self):
        self.begin()
        other = self.old+b'  '
        self.cfg.write_bytes(other)
        self.send('check')
        self.assertNotEqual(self.p.wait(timeout=6),0)
        self.assertEqual(self.cfg.read_bytes(),other)


    def test_master_rollback(self):
        install = (root/'install.sh').read_text()
        body = install.split('cat > "$XRAY_DIR/config.json" << XEOF')[1].split('\nXEOF')[0]
        key = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
        self.old = body.replace('$PRIV',key).replace('$DOMAIN','example.com').replace('$SID','12345678').encode()
        self.cfg.write_bytes(self.old)
        lock = self.base/'master.lock'
        lock.touch(mode=0o600)
        self.req.update(expected=hashlib.sha256(self.old).hexdigest(),guard=str(lock))
        self.begin()
        self.send('check')
        self.assertEqual(self.p.stdout.readline().strip(),'verified')
        self.send('abort')
        self.assertEqual(self.p.stdout.readline().strip(),'rolled-back')
        self.assertEqual(self.cfg.read_bytes(), self.old)

    def test_stalled_vote(self):
        (self.base/'short').touch()
        self.begin()
        self.p.stdin.write('"')
        self.p.stdin.flush()
        self.assertEqual(self.p.wait(timeout=8),0)
        self.assertEqual(self.cfg.read_bytes(),self.old)


    def test_explicit_recovery(self):
        # Simulate hard power loss after exchange, before the final vote.
        old_op = 'B'*26
        backup = self.base/('.xkit-camo-'+old_op)
        backup.mkdir(mode=0o700)
        snap = worker['xray_snapshot'](self.cfg)
        self.cfg.rename(backup/'config.json')
        changed = self.old.replace(b'1.1.1.1',b'8.8.4.4')
        self.cfg.write_bytes(changed)
        self.cfg.chmod(0o600)
        journal = self.base/'.xkit-dns-intent'
        journal.touch(mode=0o600)
        journal.write_text(json.dumps([old_op,snap[:-1],worker['digest'](self.old),worker['digest'](changed)]))
        # A new owner vote may only restore the exact displaced list.
        self.req['servers'] = self.body['dns']['servers']
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind(('1.1.1.1',53))
            sock.settimeout(.1)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as other:
                other.bind(('8.8.8.8',53))
                other.settimeout(.1)
                done = threading.Event()
                threads = [threading.Thread(target=answer_dns,args=(s,done)) for s in (sock,other)]
                for th in threads: th.start()
                try:
                    info = self.start()
                    self.assertEqual(info['previous'],['8.8.4.4','8.8.8.8'])
                    self.assertEqual(self.cfg.read_bytes(),changed)
                    self.send('begin')
                    self.assertEqual(self.p.stdout.readline().strip(),'applied')
                    self.send('check')
                    self.assertEqual(self.p.stdout.readline().strip(),'verified')
                    self.send(self.req['op'])
                    self.assertEqual(self.p.stdout.readline().strip(),'committed')
                    self.assertEqual(self.cfg.read_bytes(),self.old)
                    self.assertFalse(journal.exists())
                finally:
                    done.set()
                    for th in threads: th.join()


if __name__ == '__main__':
    unittest.main()
