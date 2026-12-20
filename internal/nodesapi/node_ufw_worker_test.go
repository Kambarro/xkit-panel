package nodesapi

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The worker sees only this directory in PATH. No SSH, system ufw or host lock.
func ufwLab(t *testing.T, mode string) (string, func() string) {
	t.Helper()
	dir := t.TempDir()
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put("ip", "#!/bin/sh\necho '[]'\n")
	put("rules", ufw4+ufw6)
	put("ufw", `#!/usr/bin/python3 -I
from pathlib import Path
import sys,os,fcntl
lock=open('ufw.lock','a')
fcntl.lockf(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
mode=os.environ['MODE']
a=sys.argv[1:]
p=Path('rules')
head,policy,*rows=p.read_text().splitlines()
def save():p.write_text('\n'.join([head,policy]+rows)+'\n')
if a[0]=='status':
 if Path('fail-status').exists():
  Path('fail-status').unlink()
  sys.exit(1)
 if mode=='ops-undo-exit-status' and a[1]=='numbered' and Path('restored').exists():Path('v6').touch()
 if mode=='ops-undo-late' and a[1]=='numbered' and Path('restored').exists():
  if Path('read').exists():Path('v6').touch()
  Path('read').touch()
 print(head)
 if a[1]=='verbose':print(policy)
 print('To     Action    From\n--     ------    ----')
 for i,row in enumerate(rows,1):
  if mode=='bad-index' and a[1]=='numbered':i+=1
  print(('[%2d] '%i if a[1]=='numbered' else '')+row)
 if a[1]=='numbered' and Path('race').exists():
  Path('race').unlink()
  if mode!='rollback-rewrite':rows.insert(3,'443/udp DENY IN Anywhere # admin')
  save()
 sys.exit(1 if mode=='bad-status' else 0)
with open('trace','a') as log:print(*a,file=log)
if a[0]=='delete':
 i=int(a[1])-1
 assert rows[i].endswith(' # XKIT:node-tunnel')
 if mode=='external-delete':rows.pop(i);save();sys.exit(1)
 if mode=='prompt-drift':rows[0]+=' # changed';save()
 if mode=='ops-prompt':Path('v6').touch()
 print("Deleting:\n allow 443/udp comment '%s'"%('admin' if mode=='replaced' else 'XKIT:node-tunnel'))
 assert input('Proceed with operation (y|n)? ')=='y'
 if mode!='noop':rows.pop(i)
 if mode=='ops-mid':Path('v6').touch()
 if mode=='drift':rows[0]+=' # user'
 save()
 sys.exit(1 if mode=='partial' and i==3 else 0)
sys.exit('unexpected CLI write')
`)
	put("fake_ufw.py", `
from pathlib import Path
from types import SimpleNamespace
import os,fcntl
lock=None
def create_lock(lockfile,dryrun):
 global lock
 assert lockfile=='ufw.lock' and not dryrun
 lock=open(lockfile,'w')
 fcntl.lockf(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 return lock
def release_lock(f):f.close()
def parse_command(argv):
 a=argv[1:]
 args=a[2:] if a[0]=='insert' else a
 network=args[4]
 assert args==['allow','proto','udp','from',network,'to',network,'port','443','comment','XKIT:node-tunnel'],a
 family={'::/0':'v6','0.0.0.0/0':'v4'}[network]
 if family=='v6' and os.environ['MODE']=='ops-undo-race' and Path('trace').exists():
  # Another writer restored even the same tagged row before the locked check.
  Path('rules').write_text(Path('prior').read_text())
  Path('v6').touch()
 if os.environ['MODE']=='unsupported' and family=='v4':raise ValueError('unsupported API')
 return SimpleNamespace(action='allow',dryrun=False,force=False,data=dict(rule=a,iptype=family))
class UFWFrontend:
 def __init__(self,dryrun):
  assert not dryrun and not lock.closed
 def do_action(self,action,a,family,force):
  assert not lock.closed and not force
  p=Path('rules')
  head,policy,*rows=p.read_text().splitlines()
  if action.startswith('status-'):
   numbered=action=='status-numbered'
   if numbered and os.environ['MODE']=='ops-undo-locked' and not any('443/udp (v6)' in r for r in rows) and any('443/udp ALLOW IN Anywhere' in r for r in rows):Path('v6').touch()
   if os.environ['MODE']=='rollback-policy' and not any('XKIT:' in r for r in rows):policy='Default: allow (incoming)'
   return '\n'.join([head]+([] if numbered else [policy])+['To     Action    From','--     ------    ----']+
                    [('[%2d] '%i if numbered else '')+r for i,r in enumerate(rows,1)])
  assert action=='allow'
  with open('trace','a') as log:print(*a,file=log)
  v6=family=='v6'
  mode=os.environ['MODE']
  if v6 and mode=='ops-undo-write':Path('v6').touch()
  if v6 and mode=='ops-undo-late':Path('restored').touch()
  idx=int(a[1])-1 if a[0]=='insert' else len(rows) if v6 else next((i for i,r in enumerate(rows) if '(v6)' in r),len(rows))
  rows.insert(idx,('443/udp (v6) ALLOW IN Anywhere (v6)' if v6 else '443/udp ALLOW IN Anywhere')+' # XKIT:node-tunnel')
  p.write_text('\n'.join([head,policy]+rows)+'\n')
  if not v6:return
  if mode=='ops-undo-exit-status':Path('restored').touch();raise SystemExit(1)
  if mode in ('ops-undo-exit','ops-undo-snapshot','ops-undo-foreign'):Path('v6').touch()
  if mode=='ops-undo-snapshot':Path('fail-status').touch()
  if mode=='ops-undo-ip-error':Path('fail-ip').touch()
  if mode=='ops-undo-foreign':
   rows[idx]=rows[idx].replace('XKIT:node-tunnel','admin')
   p.write_text('\n'.join([head,policy]+rows)+'\n')
  if mode in ('ops-undo-exit','ops-undo-ip-error','ops-undo-foreign','ops-undo-stable'):raise SystemExit(1)
`)
	return dir, func() string {
		b, e := os.ReadFile(filepath.Join(dir, "rules"))
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
}

func labUFWScript(code string) string {
	return strings.NewReplacer(
		"/run/xkit-node-ufw.lock", "./lock", "/run/ufw.lock", "ufw.lock",
		"/etc/ufw/user.rules", "rules", "/etc/ufw/user6.rules", "rules",
		"from ufw.frontend import", "sys.path.insert(0, os.getcwd())\nfrom fake_ufw import",
		"from ufw.util import", "from fake_ufw import",
	).Replace(code)
}

func labWorker(t *testing.T, dir, mode string) *exec.Cmd {
	t.Helper()
	code, err := os.ReadFile("node_ufw.py")
	if err != nil {
		t.Fatal(err)
	}
	script := labUFWScript(string(code))
	if mode == "timeout" {
		script = strings.ReplaceAll(script, "VOTE_TIMEOUT = 45", "VOTE_TIMEOUT = 0.1")
	}
	cmd := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-c", script)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + dir, "MODE=" + mode, "SSH_CONNECTION=192.0.2.1 54321 10.1.1.1 32123"}
	return cmd
}

func TestNodeUFWWorker(t *testing.T) {
	for _, mode := range []string{"commit", "eof", "term", "timeout", "partial", "drift", "late-drift", "bad-index", "bad-status", "noop", "replaced", "stale", "external-delete", "prompt-drift", "rollback-deny", "rollback-rewrite", "rollback-policy", "unsupported"} {
		t.Run(mode, func(t *testing.T) {
			dir, current := ufwLab(t, mode)
			before := current()
			cmd := labWorker(t, dir, mode)
			out, _ := cmd.StdoutPipe()
			in, _ := cmd.StdinPipe()
			var stderr strings.Builder
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			s := bufio.NewScanner(out)
			if s.Scan() {
				if mode == "stale" {
					os.WriteFile(filepath.Join(dir, "rules"), []byte(strings.Replace(before, "# XKIT:node-tunnel", "# user", 1)), 0600)
				}
				fmt.Fprintln(in, "apply")
				if s.Scan() {
					if strings.Contains(current(), "XKIT:node-tunnel") {
						t.Fatal("not removed")
					}
					switch mode {
					case "commit":
						fmt.Fprintln(in, "commit")
					case "rollback-deny", "rollback-rewrite":
						if err := os.WriteFile(filepath.Join(dir, "race"), nil, 0600); err != nil {
							t.Fatal(err)
						}
						in.Close()
					case "late-drift":
						os.WriteFile(filepath.Join(dir, "rules"), []byte(current()+"42/tcp ALLOW IN Anywhere\n"), 0600)
						fmt.Fprintln(in, "commit")
					case "term":
						if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
							t.Fatal(err)
						}
					case "timeout":
					default:
						in.Close()
					}
				}
			}
			var last string
			for s.Scan() {
				last = s.Text()
			}
			err := cmd.Wait()
			if (mode == "commit") != (err == nil) || mode == "commit" && last != "committed" {
				t.Fatalf("%v: %s %s", err, last, stderr.String())
			}
			got := current()
			trace, _ := os.ReadFile(filepath.Join(dir, "trace"))
			want := before
			switch mode {
			case "unsupported":
				if len(trace) != 0 {
					t.Fatalf("mutated without rollback API: %s", trace)
				}
			case "commit", "late-drift", "rollback-deny", "rollback-rewrite", "rollback-policy":
				want = strings.ReplaceAll(strings.ReplaceAll(before, "443/udp ALLOW IN Anywhere # XKIT:node-tunnel\n", ""), "443/udp (v6) ALLOW IN Anywhere (v6) # XKIT:node-tunnel\n", "")
				if mode == "rollback-deny" {
					want = strings.Replace(want, "10.1.1.1 443/udp", "443/udp DENY IN Anywhere # admin\n10.1.1.1 443/udp", 1)
				}
				if strings.HasPrefix(mode, "rollback-") {
					if strings.Contains(string(trace), "allow proto udp") || strings.Contains(stderr.String(), "rolled-back") {
						t.Fatalf("unsafe rollback: %s\n%s", trace, got)
					}
				}
				if mode == "late-drift" {
					want += "42/tcp ALLOW IN Anywhere\n"
				}
			case "external-delete":
				want = strings.Replace(before, "443/udp (v6) ALLOW IN Anywhere (v6) # XKIT:node-tunnel\n", "", 1)
			case "prompt-drift":
				want = strings.Replace(before, "80/tcp ALLOW IN Anywhere", "80/tcp ALLOW IN Anywhere # changed", 1)
			case "drift":
				want = strings.Replace(strings.Replace(before, "443/udp (v6) ALLOW IN Anywhere (v6) # XKIT:node-tunnel\n", "", 1), "80/tcp ALLOW IN Anywhere", "80/tcp ALLOW IN Anywhere # user", 1)
			case "stale":
				want = strings.Replace(before, "# XKIT:node-tunnel", "# user", 1)
			}
			if got != want {
				t.Fatalf("%s: %s", got, stderr.String())
			}
			if (mode == "eof" || mode == "timeout" || mode == "partial") && (strings.Count(string(trace), "allow proto udp") != 2 || !strings.HasPrefix(stderr.String(), "rolled-back\n")) {
				t.Fatalf("rollback not exercised: %s %s", trace, stderr.String())
			}
		})
	}
}
