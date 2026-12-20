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
	for _, mode := range []string{"commit", "busy", "disabled", "wrong outbound", "wrong ssh", "before traffic", "after traffic", "before camo", "after camo", "changed ssh", "drift db", "drift master", "drift inventory", "unsigned", "rollback-deny"} {
		t.Run(mode, func(t *testing.T) {
			dir, current := ufwLab(t, mode)
			put := func(name, content string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0700); err != nil {
					t.Fatal(err)
				}
			}
			put("rules", ufw4)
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
			put("worker", labUFWScript(nodeUFWProgram))
			put("ssh", `#!/usr/bin/python3 -I
import sys,os,shlex
from pathlib import Path
os.chdir(os.environ['PATH'])
cmd=sys.argv[-1]
conn='192.0.2.1 5555 10.1.1.1 32123'
if 'HostName=site.example.org' in sys.argv:
 import json
 print(json.dumps(dict(connection=conn,inventory='[]',ufw=Path('rules').read_text())))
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
			if e != nil || s.UFW.Repairable != (mode != "disabled" && mode != "wrong outbound" && mode != "unsigned") {
				t.Fatal(e, s.UFW)
			}
			probes, sites := 0, 0
			checks := ufwChecks{
				resolve: func(context.Context, string, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
				},
				traffic: func(_ context.Context, ob map[string]any) (time.Duration, error) {
					probes++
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
