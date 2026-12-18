package nodesapi

import (
	"os/exec"
	"strings"
	"testing"
)

// Isolated Python: no real executables on PATH; no real config locations.
func TestSSHMoveSupervisor(t *testing.T) {
	for _, scenario := range strings.Fields("active inactive absent v6 deny inactive-deny limit malformed stale socket invalid reload eof armed final done changed recover crash busy enabled deny-status existing unrelated restore-error swap-owner") {
		t.Run(scenario, func(t *testing.T) {
			cmd := exec.Command("python3", "-I", "-c", supervisorHarness, scenario, t.TempDir())
			cmd.Env = []string{"PATH=/nonexistent"}
			cmd.Stdin = strings.NewReader(sshMoveProgram)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("%v: %s", e, out)
			}
		})
	}
}

const supervisorHarness = `
import sys, pathlib, os
scenario, root=sys.argv[1:]; root=pathlib.Path(root)
ns={'__name__':'test'}
exec(sys.stdin.read(),ns)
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
  assert args[2:-1]==('from',src,'to',dst,'port','34567','proto','tcp','comment'),args
  rules.append(' '.join(args[:-1])+" '"+args[-1]+"'");return 'Rule added'
 if args[:3]==('ufw','--force','delete'):
  assert len(rules)>len(base) and args[3:]==('allow','from',src,'to',dst,'port','34567','proto','tcp'),args
  rules.pop(len(base));return 'Rule deleted'
 raise AssertionError(args)
def readports(cfg):return [l.split()[1] for l in cfg.read_text().splitlines() if l.strip().startswith('Port ')]
def exchange(event):
 global before_swap
 events.append(event)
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
