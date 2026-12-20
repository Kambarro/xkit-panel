package nodesapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestRepairNodeUFW(t *testing.T) {
	for _, mode := range []string{
		"ops", "ops-post-ips", "ops-post-acl", "ops-post-v6",
		"ops-admin", "ops-invalid", "ops-eof", "ops-before", "ops-prompt", "ops-mid", "ops-commit",
		"ops-undo", "ops-undo-locked", "ops-undo-write", "ops-undo-late",
		"ops-undo-exit", "ops-undo-exit-status", "ops-undo-snapshot", "ops-undo-ip-error", "ops-undo-foreign", "ops-undo-stable", "ops-undo-race",
		"commit", "busy", "disabled", "wrong outbound", "wrong ssh", "before traffic", "after traffic",
		"before camo", "after camo", "changed ssh", "drift db", "drift master", "drift inventory", "unsigned", "rollback-deny",
	} {
		t.Run(mode, func(t *testing.T) {
			dir, current := ufwLab(t, mode)
			put := func(name, content string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0700); err != nil {
					t.Fatal(err)
				}
			}
			put("rules", ufw4)
			ops := strings.HasPrefix(mode, "ops")
			if ops {
				rules := opsRules() + "44/tcp (v6) DENY IN Anywhere (v6) # keep order\n"
				ips := opsIPs
				if mode == "ops-admin" {
					rules += "2001:db8::8 440:450/udp ALLOW IN 2001:db8::4\n"
				}
				if mode == "ops-invalid" {
					ips = strings.Replace(ips, "}]", `},{"family":"inet6","local":"fd00::1","scope":"global"}]`, 1)
				}
				put("rules", rules)
				if mode == "ops-undo-race" {
					put("prior", rules)
				}
				put("inventory", ips)
				put("ip", `#!/usr/bin/python3 -I
from pathlib import Path
import json
if Path('fail-ip').exists():raise SystemExit(1)
ips=json.loads(Path('inventory').read_text())
if Path('v6').exists():ips[0]['addr_info'].append(dict(family='inet6',local='2001:db8::2',scope='global'))
print(json.dumps(ips))
`)
			}
			if mode == "drift inventory" {
				put("ip", `#!/bin/sh
if [ -e trace ];then echo '[]';else echo '[{"addr_info":[{"local":"192.0.2.9","scope":"global"}]}]';fi
`)
			}
			if mode == "unsigned" {
				put("rules", strings.ReplaceAll(ufw4, "XKIT:node-tunnel", "admin"))
			}
			before := current()
			st, err := store.Open(filepath.Join(dir, "lab.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			n := store.Node{ID: "a", Name: "lab", Host: "site.example.org", Tunnel: "hysteria2", SSHPort: 32123, Port: 443, Enabled: mode != "disabled", Health: "alive", TunnelCfg: `{"sni":"site.example.org","hy2Pass":"test-only","hy2Obfs":"fixture"}`}
			if err = st.UpsertNode(n); err != nil {
				t.Fatal(err)
			}
			a := New(st)
			params := tunnel.Params{Host: n.Host, Transport: tunnel.Hysteria2, Port: 443, SNI: n.Host, Hy2Pass: "test-only", Hy2Obfs: "fixture"}
			if mode == "wrong outbound" {
				params.Host = "other.example.org"
			}
			outbound, _ := params.MasterOutbound(n.ID)
			a.MasterSnapshot = func() ([]byte, error) { return json.Marshal(map[string]any{"outbounds": []any{outbound}}) }
			put("original", nodeUFWProgram)
			script := labUFWScript(nodeUFWProgram)
			// Corrupt only the report, not the worker's saved rules. Go must withhold commit.
			if strings.HasPrefix(mode, "ops-post-") {
				script = strings.Replace(script, `    print(json.dumps(dict(connection=`, `    if decision==b'commit':
        if os.environ['MODE']=='ops-post-acl':text=text.replace('443/udp ALLOW IN 192.0.2.1','440:450/udp ALLOW IN 192.0.2.1')
        if os.environ['MODE']=='ops-post-v6':text+='443/udp (v6) ALLOW IN Anywhere (v6) # admin\n'
    print(json.dumps(dict(connection=`, 1)
				script = strings.Replace(script, `inventory=json.dumps(inventory)`, `inventory=json.dumps([] if decision==b'commit' and os.environ['MODE']=='ops-post-ips' else inventory)`, 1)
			}
			put("worker", script)
			put("ssh", `#!/usr/bin/python3 -I
import sys,os,shlex
from pathlib import Path
os.chdir(os.environ['PATH'])
cmd=sys.argv[-1]
conn='192.0.2.1 5555 10.1.1.1 32123'
ips='[]'
if Path('inventory').exists():
 conn=conn.replace('10.1.1.1','192.0.2.10')
 ips=Path('inventory').read_text()
if 'HostName=site.example.org' in sys.argv:
 import json
 print(json.dumps(dict(connection=conn,inventory=ips,ufw=Path('rules').read_text())))
 sys.exit()
assert set(('HostName=192.0.2.10','HostKeyAlias=[site.example.org]:32123','StrictHostKeyChecking=yes','ControlPath=none','32123')) <= set(sys.argv)
if 'xkit-node-ufw.lock' in cmd:
 os.environ['SSH_CONNECTION']=conn if os.environ['MODE']!='wrong ssh' else conn.replace('32123','22')
 assert shlex.split(cmd)==['python3','-I','-c',Path('original').read_text()]
 exec(Path('worker').read_text(),{'__name__':'__main__'})
elif 'CAMO_READY' in cmd:
 if os.environ['MODE']=='changed ssh' and Path('trace').exists():conn=conn.replace('192.0.2.1','192.0.2.5')
 assert cmd.rstrip().endswith('check') and 'SSH_CONNECTION' in cmd
 print(conn);print('CAMO_READY','a'*64)
else:
 assert 'SSH_CONNECTION' in cmd
 print(conn)
`)
			t.Setenv("PATH", dir)
			t.Setenv("MODE", mode)
			s, e := a.CheckNodeSecurity(t.Context(), n)
			if e != nil || s.UFW.Repairable != (mode != "disabled" && mode != "wrong outbound" && mode != "unsigned" && mode != "ops-admin" && mode != "ops-invalid") {
				t.Fatal(e, s.UFW)
			}
			if s.UFW.OK || (s.UFW.RepairBlock == "") != s.UFW.Repairable {
				t.Fatal(s.UFW)
			}
			if mode == "wrong outbound" && s.UFW.RepairBlock != "ufw_tunnel" {
				t.Fatal(s.UFW)
			}
			probes, sites := 0, 0
			checks := ufwChecks{
				resolve: func(context.Context, string, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
				},
				traffic: func(_ context.Context, ob map[string]any) (time.Duration, error) {
					probes++
					if probes == 1 && mode == "ops-before" || probes == 2 && (mode == "ops-commit" || mode == "ops-undo") {
						put("v6", "")
					}
					if probes == 2 && (strings.HasPrefix(mode, "ops-undo") || mode == "ops-eof") {
						return 0, errors.New("down")
					}
					if !validPathOutbound(ob) || ob["settings"].(map[string]any)["address"] != "192.0.2.10" {
						t.Fatal("wrong probe")
					}
					if unlock, e := a.LockNodeChange(n.ID); e == nil {
						unlock()
						t.Fatal("not locked")
					}
					if probes == 2 && mode == "rollback-deny" {
						put("race", "")
						return 0, errors.New("down")
					}
					if probes == 1 && mode == "before traffic" || probes == 2 && mode == "after traffic" {
						return 0, errors.New("down")
					}
					if probes == 2 && mode == "drift db" {
						if _, e := st.DB().Exec(`UPDATE nodes SET ssh_port=32124 WHERE id='a'`); e != nil {
							t.Fatal(e)
						}
					}
					if probes == 2 && mode == "drift master" {
						outbound["settings"].(map[string]any)["port"] = 444
					}
					return time.Millisecond, nil
				},
				https: func(_ context.Context, domain, addr, digest string) error {
					sites++
					if domain != n.Host || addr != "192.0.2.10:443" || digest != strings.Repeat("a", 64) {
						t.Fatal(domain, addr, digest)
					}
					if sites == 1 && mode == "before camo" || sites == 2 && mode == "after camo" {
						return errors.New("down")
					}
					return nil
				},
			}
			if mode == "busy" {
				unlock, e := a.LockNodeChange(n.ID)
				if e != nil {
					t.Fatal(e)
				}
				defer unlock()
				if a.RepairNodeUFW(n.ID) == nil {
					t.Fatal("accepted busy node")
				}
				return
			}
			err = a.repairNodeUFW(n.ID, checks)
			if ops {
				trace, _ := os.ReadFile(filepath.Join(dir, "trace"))
				want := before
				if mode == "ops" {
					want = strings.Replace(strings.Replace(before, public4, "", 1), public6, "", 1)
					after, e := a.CheckNodeSecurity(t.Context(), n)
					if err != nil || probes != 2 || sites != 2 || e != nil || !after.UFW.OK || after.UFW.Repairable || after.UFW.RepairBlock != "" {
						t.Fatal(err, e, after.UFW)
					}
				} else if err == nil {
					t.Fatal("unexpected commit")
				}
				switch mode {
				case "ops-admin", "ops-invalid", "ops-before":
					if len(trace) != 0 {
						t.Fatal(string(trace))
					}
				case "ops-prompt":
					if strings.Contains(string(trace), "allow proto") {
						t.Fatal(string(trace))
					}
				case "ops-post-ips", "ops-post-acl", "ops-post-v6":
					if probes != 1 || strings.Count(string(trace), "allow proto") != 2 {
						t.Fatal(err, string(trace))
					}
				case "ops-eof":
					if probes != 2 || strings.Count(string(trace), "allow proto") != 2 || strings.Contains(err.Error(), "вручную") {
						t.Fatal(err, string(trace))
					}
				case "ops-undo-write", "ops-undo-late", "ops-undo-exit", "ops-undo-exit-status", "ops-undo-snapshot", "ops-undo-ip-error", "ops-undo-foreign", "ops-undo-stable", "ops-undo-race":
					deletes := 2
					switch mode {
					case "ops-undo-foreign":
						want = strings.Replace(before, public6, strings.Replace(public6, "XKIT:node-tunnel", "admin", 1), 1)
					case "ops-undo-stable", "ops-undo-race":
					default:
						want = strings.Replace(before, public6, "", 1)
						deletes++
					}
					if !strings.Contains(err.Error(), "вручную") || strings.Contains(string(trace), "from ::/0") != (mode != "ops-undo-race") || strings.Count(string(trace), "delete ") != deletes {
						t.Fatalf("%v trace=%s got=%s", err, trace, current())
					}
				case "ops-mid", "ops-undo-locked", "ops-commit", "ops-undo":
					want = strings.Replace(before, public6, "", 1)
					if mode == "ops-commit" || mode == "ops-undo" {
						want = strings.Replace(want, public4, "", 1)
					}
					if !strings.Contains(err.Error(), "вручную") || strings.Contains(string(trace), "from ::/0") {
						t.Fatal(err, string(trace))
					}
				}
				if current() != want {
					t.Fatalf("%v trace=%s got=%s", err, trace, current())
				}
				return
			}
			if mode == "commit" {
				if err != nil || probes != 2 || sites != 2 || current() != strings.Replace(before, "443/udp ALLOW IN Anywhere # XKIT:node-tunnel\n", "", 1) {
					t.Fatalf("%v probes=%d sites=%d %s", err, probes, sites, current())
				}
				return
			}
			if mode == "rollback-deny" {
				want := strings.Replace(before, "443/udp ALLOW IN Anywhere # XKIT:node-tunnel", "443/udp DENY IN Anywhere # admin", 1)
				if err == nil || !strings.Contains(err.Error(), "проверьте правила ноды вручную") || current() != want {
					t.Fatalf("%v %s", err, current())
				}
				return
			}
			if err == nil || current() != before {
				t.Fatalf("%v %s", err, current())
			}
			_, traceErr := os.Stat(filepath.Join(dir, "trace"))
			changed := strings.HasPrefix(mode, "after") || strings.HasPrefix(mode, "drift") || mode == "changed ssh"
			if changed != (traceErr == nil) {
				t.Fatalf("unexpected write state %v %v", traceErr, err)
			}
		})
	}
}
