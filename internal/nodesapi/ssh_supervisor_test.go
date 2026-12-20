package nodesapi

import (
	"os/exec"
	"strings"
	"testing"
)

// Isolated Python: no real executables on PATH; no real config locations.
func TestSSHMoveSupervisor(t *testing.T) {
	for _, scenario := range strings.Fields(`active inactive absent v6 deny inactive-deny limit malformed stale socket invalid reload eof armed final done changed recover crash busy enabled deny-status existing unrelated restore-error swap-owner
		legacy-ok legacy-missing legacy-inactive legacy-owner legacy-banned legacy-wrong-old legacy-stale legacy-db legacy-probe legacy-final legacy-lost legacy-final-lost legacy-reload
		legacy-conflicting-actions legacy-udp legacy-unknown-protocol legacy-invalid legacy-managed legacy-late legacy-before-db
		legacy-recover-once legacy-recover-failed legacy-recover-stale legacy-recover-eof legacy-recover-ssh`) {
		t.Run(scenario, func(t *testing.T) {
			cmd := exec.Command("python3", "-I", "-c", supervisorHarness, scenario, t.TempDir())
			cmd.Env = []string{"PATH=/nonexistent"}
			cmd.Stdin = strings.NewReader(sshSupervisor(strings.HasPrefix(scenario, "legacy-")))
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("%v: %s", e, out)
			}
		})
	}
}

const supervisorHarness = `
import sys, pathlib, os, subprocess, shutil
scenario, root=sys.argv[1:]; root=pathlib.Path(root)
legacy=scenario.startswith('legacy-')
ns={'__name__':'test'}
exec(sys.stdin.read().replace('/etc/fail2ban',str(root/'fail2ban')),ns)
file=root/'sshd_config';original=b'# test\n  Port 22\n';file.write_bytes(original)
src,dst=('2001:db8::1','2001:db8::2') if scenario=='v6' else ('192.0.2.1','10.1.1.1')
os.environ['SSH_CONNECTION']=src+' 12345 '+dst+' 22'
state='inactive' if scenario.startswith('inactive') else 'active'
base=['ufw allow OpenSSH']
if scenario=='existing':base+=['ufw allow 34567/tcp']
if scenario in ('deny','inactive-deny'):base+=['ufw deny 34000:35000/tcp']
if scenario=='limit':base+=['ufw limit OpenSSH']
if scenario=='malformed':base+=['unknown']
rules=base.copy(); reloads=[];ports=['22'];events=[]
if legacy:
 baseDir=root/'fail2ban';jails=baseDir/'jail.d';jails.mkdir(parents=True)
 managed=jails/'xkit-node-sshd.local'
 owner=baseDir/'jail.local'
 if scenario=='legacy-owner':owner.write_text('[sshd]\nport = 22,2222\n')
 if scenario=='legacy-managed':
  before=ns['config'].format(port='22',peer=src).encode();managed.write_bytes(before)
 active='2222' if scenario=='legacy-wrong-old' else '22'
 changes=[];checks=[]
 shutil.which=lambda name:None if scenario=='legacy-missing' else name
 def client(args,**kw):
  global active
  code=0;out=''
  if args==('systemctl','is-active','--quiet','fail2ban'):code=3 if scenario=='legacy-inactive' else 0
  else:
   assert args[0]=='fail2ban-client' and scenario!='legacy-missing',args
   if args[1:]==('get','sshd','banip'):out=src if scenario=='legacy-banned' else '203.0.113.1'
   elif args[1:]==('get','sshd','actions'):
    out='The jail sshd has the following actions:\niptables-multiport'
    if scenario=='legacy-conflicting-actions':out+='\nother'
   elif args[1:]==('get','sshd','action','other','port'):out='12345'
   elif args[1:]==('-t',) and scenario=='legacy-invalid':code=1
   elif args[1:]==('get','sshd','action','iptables-multiport','port'):checks.append(active);out=active
   elif args[1:]==('get','sshd','action','iptables-multiport','protocol'):
    out='udp' if scenario=='legacy-udp' else 'tcp'
    if scenario=='legacy-unknown-protocol':code=1
   elif args[1:]==('reload','sshd'):
    dest=next(l[7:] for l in managed.read_text().splitlines() if l.startswith('port = ')) if managed.exists() else '22'
    changes.append(dest)
    if scenario.startswith('legacy-recover-') and dest=='22,34567' and active=='34567':
     if scenario=='legacy-recover-failed' or changes.count(dest)==2:code=1
     elif scenario!='legacy-recover-stale':active=dest
    elif scenario=='legacy-reload' and dest=='34567':code=1
    elif not (scenario=='legacy-stale' or scenario=='legacy-final' and dest=='34567'):active=dest
   else:assert args[1:] in (('-t',),('status','sshd')),args
  return subprocess.CompletedProcess(args,code,out,'')
 subprocess.run=client
def run(*args):
 global ports
 if args==('systemctl','is-active','ssh.service'):return 'active'
 if 'UnitFileState' in args:return 'enabled' if scenario=='enabled' else 'disabled'
 if args[:2]==('systemctl','show'):return 'active' if scenario=='socket' else 'inactive'
 if args==('systemctl','start','ssh.service'):
  assert scenario=='crash' and file.read_bytes()==original
  ports=readports(file);return ''
 if args==('systemctl','reload','ssh.service'):
  if scenario=='crash':ports=[];raise RuntimeError('lost daemon')
  reloads.append(file.read_bytes());ports=readports(file)
  if legacy:assert set(ports)<=set(active.split(',')) and checks[-1]==active,(ports,active,checks)
  if scenario=='legacy-recover-ssh' and len(reloads)==3:ports=[];raise OSError('reload interrupted')
  if scenario=='reload' and len(reloads)==1:raise RuntimeError('reload')
  return ''
 if args[0]=='ss' and scenario=='busy':return 'sshd'
 if args[0]=='ss':return 'sshd' if args[-1].split(':')[-1] in ports else ''
 if args[0]=='sshd':
  cfg=pathlib.Path(args[-1]) if '-f' in args else file
  if scenario=='restore-error' and reloads and cfg.read_bytes()==original:raise RuntimeError('restore failed')
  if scenario=='invalid' and '34567' in readports(cfg):raise RuntimeError('invalid')
  return '\n'.join('port '+p for p in readports(cfg)) if '-T' in args else ''
 if args==('ufw','status'):
  out='Status: '+state
  if scenario=='deny-status':out+='\nAnywhere DENY 192.0.2.1'
  if state=='active' and len(rules)>len(base) and scenario!='stale':out+='\n'+dst+' 34567/tcp ALLOW '+src+' # '+rules[-1].split("'")[1]
  return out
 if args==('ufw','show','added'):
  # A snapshot can still show our owner when another writer has replaced it.
  snapshot=before_swap if scenario=='swap-owner' and events else rules
  return "Added user rules (see 'ufw status' for running firewall):\n"+'\n'.join(snapshot)
 if args[:2]==('ufw','allow'):
  if legacy:assert checks and checks[-1]=='22,34567',(scenario,checks)
  assert args[2:-1]==('from',src,'to',dst,'port','34567','proto','tcp','comment'),args
  rules.append(' '.join(args[:-1])+" '"+args[-1]+"'");return 'Rule added'
 if args[:3]==('ufw','--force','delete'):
  assert len(rules)>len(base) and args[3:]==('allow','from',src,'to',dst,'port','34567','proto','tcp'),args
  rules.pop(len(base));return 'Rule deleted'
 raise AssertionError(args)
def readports(cfg):return [l.split()[1] for l in cfg.read_text().splitlines() if l.strip().startswith('Port ')]
def exchange(event):
 global before_swap,active
 events.append(event)
 if legacy:
  if event=='protected-dual 34567':
   assert active=='22,34567'
   if scenario=='legacy-before-db':active='22'
   return 'abort' if scenario in ('legacy-probe','legacy-managed') else 'saving'
  if event=='armed':
   if scenario=='legacy-lost':raise RuntimeError('EOF')
   return 'abort' if scenario=='legacy-db' else 'finish'
  if event=='protected-single 34567':
   assert active=='34567' and checks[-1]=='34567' and ports==['34567']
   if scenario in ('legacy-final-lost','legacy-recover-eof'):raise RuntimeError('EOF')
   if scenario.startswith('legacy-recover-'):return 'recover'
   if scenario=='legacy-late':active='22'
   return 'commit'
  if event=='fail2ban':return 'recover'
  assert event=='restored-dual' and active=='22,34567',event
  return 'abort'
 if scenario=='swap-owner':
  before_swap=rules.copy()
  rules[-1]=rules[-1].split(' comment')[0]+" comment 'operator'"
  return 'abort'
 if scenario=='unrelated':rules.append('ufw allow 443');raise RuntimeError('EOF')
 if scenario=='restore-error':raise RuntimeError('EOF')
 if scenario=='recover' and event=='single':return 'recover'
 if event=='restored-dual':return 'abort'
 if scenario=='changed':rules[-1]=rules[-1].split(' comment')[0];raise RuntimeError('other owner')
 if scenario=={'dual':'eof','armed':'armed','single':'final'}.get(event):raise RuntimeError('EOF')
 return {'dual':'saving','armed':'finish','single':'commit'}[event]
ns.update(run=run,exchange=exchange,has_ufw=lambda:scenario!='absent')
if legacy:
 try:outcome=ns['move'](src,dst,'34567',file,legacy=True)
 except RuntimeError:
  if scenario not in ('legacy-lost','legacy-final-lost','legacy-recover-eof'):raise
 except OSError:
  if scenario!='legacy-recover-ssh':raise
 except SystemExit as err:
  if scenario not in ('legacy-recover-failed','legacy-recover-stale') or not err.code:raise
  assert events[-1]=='protected-single 34567' and ports==readports(file)==['34567'] and active=='34567',(events,ports,active)
  assert changes==['22,34567','34567','22,34567','22,34567'],changes
  sys.exit(0)
 if scenario=='legacy-ok':
  assert changes==['22,34567','34567'] and active=='34567' and ports==['34567'],(changes,ports)
 elif scenario in ('legacy-lost','legacy-final-lost','legacy-recover-eof','legacy-recover-ssh'):
  assert active=='22,34567' and ports==['22','34567'],(active,ports)
 elif scenario=='legacy-recover-once':
  assert events[-1]=='restored-dual' and changes==['22,34567','34567','22,34567','22,34567','22'],(events,changes)
  assert file.read_bytes()==original and ports==['22'] and active=='22' and not managed.exists()
 else:
  assert file.read_bytes()==original and ports==['22'],(scenario,ports,changes)
  if scenario=='legacy-managed':assert managed.read_bytes()==before
  else:assert not managed.exists()
  if scenario in ('legacy-probe','legacy-db','legacy-final','legacy-reload','legacy-managed','legacy-late','legacy-before-db'):
   assert active=='22' and checks[-1]=='22' and changes[-1]=='22',changes
   if scenario=='legacy-before-db':assert outcome=='fail2ban' and events==['protected-dual 34567'],events
   if scenario in ('legacy-final','legacy-reload','legacy-late'):assert events[-2:]==['fail2ban','restored-dual'],events
  else:
   assert outcome=='fail2ban' and not events and rules==base and not reloads,(outcome,events)
   if scenario=='legacy-stale':assert changes==['22,34567','22'] and checks[-1]=='22',changes
   else:assert not changes,changes
   if scenario=='legacy-owner':assert owner.read_text()=='[sshd]\nport = 22,2222\n'
 sys.exit(0)
ok=scenario in ('active','inactive','absent','v6','done')
try:outcome=ns['move'](src,dst,'34567',file)
except RuntimeError as err:
 if ok:raise
else:assert ok or scenario in ('recover','swap-owner') or (scenario in ('socket','enabled','busy') and outcome=='unchanged'),scenario
if scenario=='swap-owner':assert rules[-1].endswith(" comment 'operator'"),rules
if scenario in ('stale','invalid','reload','eof','changed','recover','crash','swap-owner','restore-error','unrelated'):
 assert len(rules)>len(base) and '34567' in rules[len(base)],rules
 if scenario=='unrelated':assert rules[-1]=='ufw allow 443',rules
elif not ok and scenario not in ('armed','final'):assert rules==base,rules
if ok:
 assert events==['dual','armed','single'] and ports==['34567'] and len(reloads)==2,(events,ports)
 assert len(rules)==len(base)+(scenario!='absent')
elif scenario=='restore-error':assert '34567' in ports
elif scenario in ('armed','final'):
 assert ports==['22','34567'] and len(rules)>len(base),(ports,rules)
else:
 if scenario=='recover':assert events[-1]=='restored-dual',events
 assert file.read_bytes()==original and ports==['22'],(ports,file.read_bytes())

 if scenario in ('socket','deny','limit','inactive-deny','malformed','stale','invalid'):assert not reloads
`
