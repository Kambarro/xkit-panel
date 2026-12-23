//go:build linux

package nodesapi

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xray"
)

// Only in a private mount, PID and network namespace populated by the lab.
func TestSwitchTransportNamespace(t *testing.T) {
	if os.Getenv("XKIT_SWITCH_NS") != "1" {
		t.Skip("requires isolated test fixtures")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" || os.Getenv("SSL_CERT_FILE") != "/etc/letsencrypt/live/example.com/fullchain.pem" {
		t.Fatal("not a private network fixture")
	}
	for _, path := range []string{"/run", "/var", "/etc", "/tmp"} {
		var st syscall.Statfs_t
		if syscall.Statfs(path, &st) != nil || st.Type != 0x01021994 /* TMPFS_MAGIC */ {
			t.Fatal("missing private mount", path)
		}
	}
	if _, err := os.Stat("/run/node/bin/xray"); err != nil || os.Geteuid() != 0 {
		t.Fatal("missing private fixture")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	put := func(path string, data []byte, mode os.FileMode) { t.Helper(); check(os.WriteFile(path, data, mode)) }
	read := func(path string) []byte { t.Helper(); data, e := os.ReadFile(path); check(e); return data }
	encode := func(v any) []byte { data, e := json.Marshal(v); check(e); return data }
	// Reuse the Go standard library's static example.com fixture. No ACME.
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	target.Listener.Close()
	var e error
	target.Listener, e = net.Listen("tcp4", "1.1.1.1:0")
	check(e)
	target.StartTLS()
	defer target.Close()
	cert := target.TLS.Certificates[0]
	key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	check(e)
	put(os.Getenv("SSL_CERT_FILE"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0644)
	put("/etc/letsencrypt/live/example.com/privkey.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	conf, e := exec.Command("python3", "-I", "-c", web+"\nprint(config('example.com',True),end='')").Output()
	check(e)
	const nginx = "/etc/nginx/conf.d/xkit-node-camo.conf"
	put(nginx, conf, 0644)
	cmdN := exec.Command("nginx")
	cmdN.Stderr = os.Stderr
	check(cmdN.Run())
	const config = "/run/node/etc/xray/config.json"
	const fw = "/etc/ufw/user.rules"
	const host = "example.com"
	const id = "switch-node"
	initial := tunnel.Params{Host: host, SNI: host, UUID: "11111111-2222-4333-8444-555555555555", Port: 443, Transport: tunnel.Hysteria2, Hy2Pass: "fixture-password", Hy2Obfs: "fixture-mask", TLSCert: os.Getenv("SSL_CERT_FILE"), TLSKey: "/etc/letsencrypt/live/example.com/privkey.pem"}
	ib, e := initial.NodeInbound()
	check(e)
	ob, e := initial.MasterOutbound(id)
	check(e)
	original := encode(map[string]any{"log": map[string]string{"loglevel": "none"}, "inbounds": []any{ib}, "outbounds": []any{map[string]string{"protocol": "freedom"}}})
	put(config, original, 0600)
	for name, script := range map[string]string{"ssh": `#!/usr/bin/python3 -I
import sys,os,shlex
os.environ['SSH_CONNECTION']='192.0.2.1 23456 192.0.2.2 22002'
cmd=shlex.split(sys.argv[-1])
assert cmd[:3]==['python3','-I','-c']
cmd[3]=cmd[3].replace('/usr/local/','/run/node/').replace('    from ufw.frontend import','    sys.path.insert(0,"/run")\n    from fakefw import').replace('    from ufw.util import','    from fakefw import')
if os.getenv('REJECT_SWITCH'):
 cmd[3]=cmd[3].replace('            commit()\n            undo.pop_all()', '            raise RuntimeError()')
if os.getenv('REJECT_SWITCH')=='lost':
 cmd[3]=cmd[3].replace("print('rolled-back',flush=True)","pass")
if os.getenv('LOSE_COMMIT'):
 cmd[3]=cmd[3].replace("print('committed',flush=True)","os._exit(1)")
if os.getenv('SWITCH_CRASH_TARGET'):
 cmd[3]=cmd[3].replace("print('committed',flush=True)","Path('/run/remote-commit').touch(); os._exit(1)")
os.execvp(cmd[0],cmd)
`, "systemctl": `#!/bin/bash
set -eu
case "$*" in
 *nginx.service) cat /run/nginx.pid;;
 'reload nginx') nginx -s reload;;
 'restart xray.service')
   if test -f /run/xray.pid;then kill "$(cat /run/xray.pid)" || :;sleep .1;fi
   /run/node/bin/xray run -config /run/node/etc/xray/config.json </dev/null >/dev/null 2>&1 &
   echo $! >/run/xray.pid;;
 *xray.service)
   echo LoadState=loaded;echo ActiveState=active;echo SubState=running;echo MainPID=$(cat /run/xray.pid)
   echo 'ExecStart={ path=/run/node/bin/xray ; argv[]=/run/node/bin/xray run -config /run/node/etc/xray/config.json ; ignore_errors=no }';;
 *) exit 1;;esac
`, "ufw": `#!/usr/bin/python3 -I
import sys
sys.path.insert(0,'/run')
import fakefw
print(fakefw.status('status-'+sys.argv[2]))
`} {
		path := "/run/bin/" + name
		check(os.Remove(path))
		put(path, []byte(script), 0700)
	}
	put("/run/fakefw.py", []byte(`from pathlib import Path
from types import SimpleNamespace
p=Path('/etc/ufw/user.rules')
def create_lock(**kw):return True
def release_lock(lock):pass
def parse_command(args):return SimpleNamespace(action='allow',force=False,dryrun=False,data={'iptype':'v4','rule':args})
def status(action):
 return 'Status: active\n'+('Default: deny (incoming), allow (outgoing)\n' if action=='status-verbose' else '')+'\n'.join((('[%2d] '%i) if action=='status-numbered' else '')+row for i,row in enumerate(p.read_text().splitlines(),1))
class UFWFrontend:
 def __init__(self,*args):pass
 def do_action(self,action,a,family,force):
  if action.startswith('status-'):return status(action)
  rows=p.read_text().splitlines()
  if action=='allow':
   i=len(rows)
   if a[1]=='insert': i=int(a[2])-1; a=a[:1]+a[3:]
   rows.insert(i,f'{a[7]} {a[9]}/{a[3]} ALLOW IN {a[5]} # {a[11]}')
  else: rows.pop(int(action.split('-')[1])-1)
  p.write_text('\n'.join(rows)+'\n')
`), 0600)
	check(exec.Command("systemctl", "restart", "xray.service").Run())
	time.Sleep(400 * time.Millisecond)
	st := providerStore(t)
	api := labSwitch(t, st)
	api.probe = func(ctx context.Context, ob map[string]any, _ tunnel.Transport, _ int) error {
		return switchHTTPS(ctx, ob, target.Listener.Addr().(*net.TCPAddr).Port)
	}
	oldTC := string(encode(map[string]any{"siteManaged": true, "uuid": initial.UUID, "sni": host, "hy2Pass": initial.Hy2Pass, "hy2Obfs": initial.Hy2Obfs}))
	check(st.UpsertNode(store.Node{ID: id, Host: host, Name: "fixture", Port: 443, SSHPort: 22002, Tunnel: string(initial.Transport), TunnelCfg: oldTC, Enabled: true}))
	api.ParamsFromCfg = func(tr, host string, port int, raw string) tunnel.Params {
		if tr == string(initial.Transport) {
			return initial
		}
		var tp tunnel.Params
		check(json.Unmarshal([]byte(raw), &tp))
		tp.Host, tp.Port, tp.Transport = host, port, tunnel.Transport(tr)
		tp.TLSCert, tp.TLSKey = initial.TLSCert, initial.TLSKey
		return tp
	}
	api.GenKeys = func() (string, string, error) {
		k, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			return "", "", e
		}
		return base64.RawURLEncoding.EncodeToString(k.Bytes()), base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), nil
	}
	const master = "/run/master.json"
	oldMaster := encode(map[string]any{"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}, ob}})
	put(master, oldMaster, 0600)
	api.MasterSnapshot = func() ([]byte, error) { return os.ReadFile(master) }
	api.RestoreLocked = func(_ string, b []byte, _ map[string]any) (bool, error) { return true, os.WriteFile(master, b, 0600) }
	oldRules := read(fw)
	blocked, e := net.Listen("tcp4", "127.0.0.1:8443")
	check(e)
	plan := func(tr tunnel.Transport, port int) TransportPlan { return api.PlanTransport(t.Context(), id, tr, port) }
	p := plan(tunnel.TCPReality, 443)
	if !p.Conflict || p.Shared443 || p.SuggestedPort != 8444 {
		t.Fatalf("occupied backend: %v / %d", p.Reason, p.SuggestedPort)
	}
	blocked.Close()
	if p = plan(tunnel.WSTLS, 443); p.Shared443 || p.Applicable || p.SuggestedPort != 8443 {
		t.Fatal("wrong WS plan", p.Reason)
	}
	if p = plan(tunnel.TCPReality, 443); !p.Shared443 || p.Applicable || p.SuggestedPort != 8443 {
		t.Fatal("no shared choice", p.Reason)
	}
	checkOld := func(t *testing.T) {
		t.Helper()
		n, e := api.camoNode(t.Context(), id)
		check(e)
		if st.NodeLastGoodCfg(id) != "" || n.config != oldTC || n.port != 443 || n.transport != "hysteria2" || !bytes.Equal(read(master), oldMaster) || !bytes.Equal(read(config), original) || !bytes.Equal(read(fw), oldRules) || !bytes.Equal(read(nginx), conf) {
			t.Fatal("incomplete rollback")
		}
		check(verifyCamoHTTPS(t.Context(), host, "192.0.2.2:443", siteHash([]byte("test node site")), nil))
	}
	checkOld(t)
	if os.Getenv("XKIT_SWITCH_PORT") == "0" {
		t.Run("crash-before-vote", func(t *testing.T) {
			var seq int
			var name, db string
			check(st.DB().QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &db))
			child := exec.Command(os.Args[0], "-test.run=^TestSwitchPanelCrashChild$")
			child.Env = append(os.Environ(), "SWITCH_CRASH_DB="+db)
			if err := child.Run(); err == nil || child.ProcessState.ExitCode() != 47 {
				t.Fatal("did not reach master write", err)
			}
			if bytes.Equal(read(master), oldMaster) || !SiteMigrationPending(st, id) {
				t.Fatal("master was changed without durable intent")
			}
			if unlock, e := New(st).LockNodeChange(id); e == nil {
				unlock()
				t.Fatal("pending mutation admitted another editor")
			}
			var intent string
			check(st.DB().QueryRow(`SELECT value FROM settings WHERE key=?`, sitePendingPrefix+id).Scan(&intent))
			for _, secret := range []string{initial.UUID, initial.Hy2Pass, initial.Hy2Obfs} {
				if strings.Contains(intent, secret) {
					t.Fatal("credential in intent")
				}
			}
			candidate := read(master)
			var originalIntent switchIntent
			check(json.Unmarshal([]byte(strings.TrimPrefix(intent, switchPrefix)), &originalIntent))
			originalIntent.Op = rand.Text()
			check(st.SetSetting(sitePendingPrefix+id, originalIntent.value()))
			if api.RecoverTransportSwitches(t.Context()) == nil || !bytes.Equal(read(master), candidate) || !SiteMigrationPending(st, id) {
				t.Fatal("wrong operation accepted as rollback proof")
			}
			check(st.SetSetting(sitePendingPrefix+id, intent))
			_, e := st.DB().Exec(`UPDATE nodes SET name='changed' WHERE id=?`, id)
			check(e)
			if api.RecoverTransportSwitches(t.Context()) == nil || !bytes.Equal(read(master), candidate) || !SiteMigrationPending(st, id) {
				t.Fatal("overwrote changed row")
			}
			_, e = st.DB().Exec(`UPDATE nodes SET name='fixture' WHERE id=?`, id)
			check(e)
			other := bytes.Replace(candidate, []byte(`"port":8443`), []byte(`"port":9443`), 1)
			put(master, other, 0600)
			if bytes.Equal(candidate, other) || api.RecoverTransportSwitches(t.Context()) == nil || !bytes.Equal(read(master), other) || !SiteMigrationPending(st, id) {
				t.Fatal("overwrote changed outbound")
			}
			put(master, candidate, 0600)
			// Simulate a crash after RestoreLocked, before the service sees the old file.
			recovering := *api
			recovering.Restart = func(context.Context) error { return errors.New("interrupted") }
			if recovering.RecoverTransportSwitches(t.Context()) == nil || !SiteMigrationPending(st, id) {
				t.Fatal("lost intent before restart")
			}
			checkOld(t)
			recovering.RestoreLocked = func(string, []byte, map[string]any) (bool, error) {
				t.Fatal("rewrote restored file")
				return false, nil
			}
			for _, mode := range []string{"rpc", "missing", "foreign", "stale-row", "stale-intent", "stale-file", "stale-position", "restart-error", "still-candidate", "node-drift", "file-drift", "recover", "already-live"} {
				t.Run(mode, func(t *testing.T) {
					active := candidate
					switch mode {
					case "already-live":
						check(st.SetSetting(sitePendingPrefix+id, intent))
						active = oldMaster
					case "missing":
						active = []byte(`{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)
					case "foreign":
						active = other
					}
					client, stop, err := labMaster(t.Context(), active)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { stop() }()
					if mode == "rpc" {
						check(client.Close())
					}
					recovering.RollbackCandidate = func(ctx context.Context, id string, file map[string]any, plan tunnel.Params, digest string) (bool, error) {
						match, err := client.CascadeRollbackCandidate(ctx, id, file, plan, digest)
						switch mode {
						case "stale-row":
							_, e := st.DB().Exec(`UPDATE nodes SET name='changed' WHERE id=?`, id)
							check(e)
							t.Cleanup(func() { _, e := st.DB().Exec(`UPDATE nodes SET name='fixture' WHERE id=?`, id); check(e) })
						case "stale-intent":
							check(st.SetSetting(sitePendingPrefix+id, originalIntent.value()))
							t.Cleanup(func() { check(st.SetSetting(sitePendingPrefix+id, intent)) })
						case "stale-file":
							put(master, other, 0600)
							t.Cleanup(func() { put(master, oldMaster, 0600) })
						case "stale-position":
							put(master, encode(map[string]any{"outbounds": []any{ob, map[string]string{"tag": "direct", "protocol": "freedom"}}}), 0600)
							t.Cleanup(func() { put(master, oldMaster, 0600) })
						}
						return match, err
					}
					recovering.Live = func(ctx context.Context, id string, ob map[string]any) bool {
						ok, err := client.CascadeMatches(ctx, id, ob, false)
						return err == nil && ok
					}
					restarts := 0
					recovering.Restart = func(ctx context.Context) error {
						restarts++
						if !SiteMigrationPending(st, id) || !bytes.Equal(read(master), oldMaster) {
							t.Fatal("restart without protected old file")
						}
						switch mode {
						case "restart-error":
							return errors.New("restart failed")
						case "still-candidate":
							return nil
						case "node-drift":
							put(fw, append(bytes.Clone(oldRules), []byte("9001/tcp DENY IN Anywhere\n")...), 0600)
							t.Cleanup(func() { put(fw, oldRules, 0600) })
						case "file-drift":
							put(master, other, 0600)
							t.Cleanup(func() { put(master, oldMaster, 0600) })
						}
						stop()
						client, stop, err = labMaster(ctx, oldMaster)
						return err
					}
					err = recovering.RecoverTransportSwitches(t.Context())
					want := 1
					if mode == "already-live" || mode == "rpc" || mode == "missing" || mode == "foreign" || strings.HasPrefix(mode, "stale-") {
						want = 0
					}
					if restarts != want || (err == nil) != (mode == "recover" || mode == "already-live") || SiteMigrationPending(st, id) != (err != nil) {
						t.Fatalf("restarts=%d, pending=%t, err=%v", restarts, SiteMigrationPending(st, id), err)
					}
				})
			}
			checkOld(t)
		})
	}
	modes := []string{"stale", "no-consent", "firewall", "shared-restart", "db", "vote", "lost", "shared"}
	if os.Getenv("XKIT_SWITCH_PORT") == "2" {
		modes = []string{"shared-xhttp"}
	}
	if os.Getenv("XKIT_SWITCH_PORT") == "1" {
		modes = []string{"port-success"}
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			p := plan(tunnel.TCPReality, 443)
			if mode == "shared-xhttp" {
				p = plan(tunnel.XHTTPReality, 443)
			}
			if mode == "vote" || mode == "lost" {
				t.Setenv("REJECT_SWITCH", mode)
			}
			if mode == "firewall" || mode == "db" || mode == "vote" || mode == "lost" || mode == "port-success" {
				p = plan(tunnel.WSTLS, p.SuggestedPort)
				if !p.Applicable {
					t.Fatal(p.Reason)
				}
			}
			if mode == "no-consent" {
				p.Shared443 = false
			}
			if mode == "stale" {
				p.Revision = strings.Repeat("a", 64)
			}
			if mode == "db" {
				_, err := st.DB().Exec(`CREATE TRIGGER reject_switch BEFORE UPDATE OF tunnel ON nodes BEGIN SELECT RAISE(FAIL,'blocked'); END`)
				if err != nil {
					t.Fatal(err)
				}
				defer st.DB().Exec("DROP TRIGGER reject_switch")
			}
			written, traffic := false, false
			err := api.applySwitch(p, func(_ string, ob map[string]any, _ []byte) error {
				written = true
				put(master, encode(map[string]any{"outbounds": []any{ob}}), 0600)
				if mode == "shared-restart" {
					return errors.New("restart")
				}
				return nil
			}, func() error { return nil }, func(ctx context.Context, ob map[string]any) error {
				traffic = true
				if mode == "firewall" {
					if bytes.Equal(read(fw), oldRules) {
						t.Error("rule was not added")
					}
					return errors.New("probe")
				}
				e := switchHTTPS(ctx, ob, target.Listener.Addr().(*net.TCPAddr).Port)
				if e != nil {
					t.Logf("%v", e)
				}
				return e
			})
			t.Logf("write=%t, probe=%t, result=%v", written, traffic, err)
			if mode == "port-success" {
				n, e := api.camoNode(t.Context(), id)
				if err != nil || e != nil || !traffic || n.port != 8443 || n.transport != "ws-tls" || !bytes.Equal(read(nginx), conf) || !bytes.Contains(read(fw), []byte("192.0.2.2 8443/tcp ALLOW IN 192.0.2.1 # XKIT:transport-")) {
					t.Fatal("wrong port commit")
				}
				return
			}
			if mode == "shared" || mode == "shared-xhttp" {
				if err != nil || !traffic {
					t.Fatal("shared failed")
				}
				n, e := api.camoNode(t.Context(), id)
				if e != nil || !n.sharedSite() || !bytes.Equal(read(fw), oldRules) {
					t.Fatal("shared state")
				}
				return
			}
			if err == nil || written != (mode != "stale" && mode != "no-consent") || traffic != (mode == "firewall" || mode == "db" || mode == "vote" || mode == "lost") || mode == "db" && !strings.Contains(err.Error(), "запись") {
				t.Fatal("wrong phase")
			}
			checkOld(t)
		})
	}
	if os.Getenv("XKIT_SWITCH_PORT") == "1" {
		before := read(fw)
		custom := []byte("192.0.2.2 8443/tcp ALLOW IN 192.0.2.9 # user ACL\n192.0.2.2 8445/tcp ALLOW IN 192.0.2.1 # XKIT:transport-AAAAAAAAAAAAAAAAAAAAAAAAAA\n")
		before = append(before, custom...)
		put(fw, before, 0600)
		for _, reject := range []bool{true, false} {
			t.Run(fmt.Sprintf("move-owned-port-reject-%t", reject), func(t *testing.T) {
				if reject {
					t.Setenv("REJECT_SWITCH", "lost")
				} else {
					t.Setenv("LOSE_COMMIT", "1")
				}
				p := plan(tunnel.WSTLS, 8444)
				if !p.Applicable {
					t.Fatal(p.Reason)
				}
				closed := false
				err := api.applySwitch(p, func(_ string, ob map[string]any, _ []byte) error {
					closed = !bytes.Contains(read(fw), []byte("8443/tcp ALLOW IN 192.0.2.1 # XKIT:transport-"))
					return os.WriteFile(master, encode(map[string]any{"outbounds": []any{ob}}), 0600)
				}, nil, func(ctx context.Context, ob map[string]any) error {
					return switchHTTPS(ctx, ob, target.Listener.Addr().(*net.TCPAddr).Port)
				})
				if !closed {
					t.Error("prior managed grant still present during vote")
				}
				if SiteMigrationPending(st, id) || reject != (err != nil) {
					t.Fatal("wrong outcome", err)
				}
				if reject {
					if !bytes.Equal(read(fw), before) {
						t.Fatal("prior ACL order not restored")
					}
					return
				}
				want := append(append(bytes.Clone(oldRules), custom...), []byte("192.0.2.2 8444/tcp ALLOW IN 192.0.2.1 # XKIT:transport-")...)
				if !bytes.HasPrefix(read(fw), want) {
					t.Fatal("unexpected ACL after move")
				}
			})
		}
		t.Run("crash-after-commit", func(t *testing.T) {
			var seq int
			var name, db string
			check(st.DB().QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &db))
			child := exec.Command(os.Args[0], "-test.run=^TestSwitchPanelCrashChild$")
			child.Env = append(os.Environ(), "SWITCH_CRASH_DB="+db, "SWITCH_CRASH_TARGET="+strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port))
			if err := child.Run(); err == nil || child.ProcessState.ExitCode() != 48 {
				t.Fatal("did not reach remote commit", err)
			}
			n, e := api.camoNode(t.Context(), id)
			check(e)
			if n.port != 8444 || !SiteMigrationPending(st, id) {
				t.Fatal("published without receipt")
			}
			before := read(master)
			actualRules := read(fw)
			put(fw, append(bytes.Clone(actualRules), []byte("9001/tcp DENY IN Anywhere\n")...), 0600)
			if api.RecoverTransportSwitches(t.Context()) == nil || !SiteMigrationPending(st, id) || !bytes.Equal(before, read(master)) {
				t.Fatal("committed despite changed UFW state")
			}
			put(fw, actualRules, 0600)
			check(api.RecoverTransportSwitches(t.Context()))
			n, e = api.camoNode(t.Context(), id)
			check(e)
			if n.port != 8446 || SiteMigrationPending(st, id) || !bytes.Equal(before, read(master)) || st.NodeLastGoodCfg(id) != string(read(config)) {
				t.Fatal("did not finalize committed pair")
			}
			check(api.RecoverTransportSwitches(t.Context()))
		})
	}
}

func labMaster(ctx context.Context, raw []byte) (*xray.Client, func(), error) {
	var cfg map[string]any
	port, e := FreeTCPPort()
	if e != nil || json.Unmarshal(raw, &cfg) != nil {
		return nil, func() {}, errors.New("bad master fixture")
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	cfg["api"] = map[string]any{"tag": "api", "listen": addr, "services": []string{"HandlerService"}}
	data, _ := json.Marshal(cfg)
	cmd := exec.CommandContext(ctx, "/usr/local/bin/xray", "run", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(data)
	if err := cmd.Start(); err != nil {
		return nil, func() {}, err
	}
	time.Sleep(200 * time.Millisecond)
	client, e := xray.Dial(addr)
	if e != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return nil, func() {}, e
	}
	return client, func() { client.Close(); cmd.Process.Kill(); cmd.Wait() }, nil
}

func labSwitch(t *testing.T, st *store.Store) *TransportSwitch {
	return &TransportSwitch{API: New(st),
		ReadLocked: func() ([]byte, error) { return os.ReadFile("/run/master.json") },
		Live: func(ctx context.Context, id string, ob map[string]any) bool {
			raw, e := os.ReadFile("/run/master.json")
			current, f := tunnel.ReadMasterOutbound(raw, id)
			if ctx.Err() != nil || e != nil || f != nil || !sameJSON(ob, current) {
				return false
			}
			client, stop, e := labMaster(ctx, raw)
			if e != nil {
				return false
			}
			defer stop()
			match, e := client.CascadeMatches(ctx, id, ob, false)
			if e != nil || !match {
				t.Error("live outbound mismatch", e)
				return false
			}
			return true
		},
		Restart: func(ctx context.Context) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("unbounded rollback")
			}
			return ctx.Err()
		},
		RestoreLocked: func(string, []byte, map[string]any) (bool, error) { t.Fatal("unexpected restore"); return false, nil },
	}
}

func TestSwitchPanelCrashChild(t *testing.T) {
	db := os.Getenv("SWITCH_CRASH_DB")
	if db == "" || os.Getenv("XKIT_SWITCH_NS") != "1" {
		t.Skip("namespace child only")
	}
	for _, path := range []string{"/run", "/var", "/etc", "/tmp"} {
		var st syscall.Statfs_t
		if syscall.Statfs(path, &st) != nil || st.Type != 0x01021994 {
			t.Fatal("not a private mount")
		}
	}
	st, e := store.Open(db)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	a := labSwitch(t, st)
	target, _ := strconv.Atoi(os.Getenv("SWITCH_CRASH_TARGET"))
	a.MasterSnapshot = func() ([]byte, error) {
		if _, e := os.Stat("/run/remote-commit"); target != 0 && e == nil {
			os.Exit(48)
		}
		return os.ReadFile("/run/master.json")
	}
	a.ParamsFromCfg = func(tr, host string, port int, raw string) tunnel.Params {
		var p tunnel.Params
		if json.Unmarshal([]byte(raw), &p) != nil {
			t.Fatal("fixture")
		}
		p.Host, p.Transport, p.Port = host, tunnel.Transport(tr), port
		p.TLSCert, p.TLSKey = os.Getenv("SSL_CERT_FILE"), "/etc/letsencrypt/live/example.com/privkey.pem"
		return p
	}
	port := 8443
	if target != 0 {
		port = 8446
	}
	p := a.PlanTransport(t.Context(), "switch-node", tunnel.WSTLS, port)
	e = a.applySwitch(p, func(_ string, ob map[string]any, _ []byte) error {
		raw, _ := json.Marshal(map[string]any{"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}, ob}})
		if err := os.WriteFile("/run/master.json", raw, 0600); err != nil {
			t.Fatal(err)
		}
		if target == 0 {
			os.Exit(47)
		} // no defers, no negative vote
		return nil
	}, nil, func(ctx context.Context, ob map[string]any) error { return switchHTTPS(ctx, ob, target) })
	t.Fatal(e)
}

// The only outbound is the generated master tunnel, the target serves verified
// HTTPS on an address assigned to lo only in the isolated lab.
func switchHTTPS(ctx context.Context, ob map[string]any, target int) error {
	port, e := FreeTCPPort()
	if e != nil {
		return e
	}
	ib := map[string]any{"protocol": "dokodemo-door", "listen": "127.0.0.1", "port": port, "settings": map[string]any{"address": "1.1.1.1", "port": target, "network": "tcp"}}
	if st := ob["streamSettings"].(map[string]any); st["security"] == "tls" {
		// Xray uses a separate verifier for WS; trust only the static fixture in this test client.
		st["tlsSettings"].(map[string]any)["certificates"] = []any{map[string]any{"certificateFile": os.Getenv("SSL_CERT_FILE"), "usage": "verify"}}
	}
	cfg, _ := json.Marshal(map[string]any{"inbounds": []any{ib}, "outbounds": []any{ob}})
	cmd := exec.CommandContext(ctx, "/usr/local/bin/xray", "run", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg)
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(350 * time.Millisecond)
	c := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "example.com"}}}
	resp, e := c.Get("https://127.0.0.1:" + strconv.Itoa(port) + "/")
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
