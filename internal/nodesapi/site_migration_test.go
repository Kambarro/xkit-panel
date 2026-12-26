package nodesapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestSiteMigrationEmbeddedWorker(t *testing.T) {
	if strings.Contains(camoWebProgram, "def prepare_reality(") {
		t.Fatal("ordinary Doctor may not rewrite Xray")
	}
	program := siteMigrationProgram("xhttp", strings.Repeat("a", 64), strings.Repeat("A", 26))
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-c", `
import sys
env={'__name__':'fixture'}
exec(sys.argv[1],env)
assert 'migration_prepare' in env['publish'].__code__.co_names
env['prepare_reality']=lambda *args: args
assert env['migration_prepare']('site.example.org',None)==('site.example.org','xhttp','a'*64,None,'A'*26)
source, entry = sys.argv[2].rsplit('sys.stdout.buffer.write(', 1)
env={'__name__':'__main__'}
exec(source,env)
assert callable(env['reality_outcome']) and env['migration_prepare'] is None
sys.argv=['-c','site.example.org','xhttp','a'*64,'A'*26]
def outcome(*args):
    assert args==tuple(sys.argv[1:])
    return b'checked'
env['reality_outcome']=outcome
exec('sys.stdout.buffer.write('+entry,env)
`, program, siteOutcomeProgram())
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "checked" {
		t.Fatalf("embedded migration: %s %v", out, err)
	}
}

func TestSiteMigrationTransaction(t *testing.T) {
	for _, mode := range []string{"verified", "other-id", "wrong-site", "stale", "rollback", "lost", "readback-failed", "readback-drift", "block-change", "tunnel-down", "refuse-marker", "refuse-clear", "erase-vote", "ignore-active", "crash"} {
		t.Run(mode, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "lab.db")
			st, err := store.Open(db)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { st.Close() }()
			const cfg = `{"uuid":"id1","shortId":"12345678","privateKey":"fixture","publicKey":"pub","path":"/original","unrelated":"keep"}`
			n := store.Node{ID: "a", Name: "one", Host: "site.example.org", Tunnel: "xhttp-reality", Port: 443, SSHPort: 22002, TunnelCfg: cfg, Enabled: true, Health: "alive"}
			if err = st.UpsertNode(n); err != nil {
				t.Fatal(err)
			}
			a := New(st)
			target, e := a.camoNode(t.Context(), n.ID)
			if e != nil {
				t.Fatal(e)
			}
			params := tunnel.Params{Host: n.Host, Transport: tunnel.XHTTPReality, Port: 443, UUID: "id1", ShortID: "12345678", PrivateKey: "fixture", PublicKey: "pub", Path: "/original"}
			if mode == "other-id" {
				params.UUID = "another"
			}
			config := func() []byte {
				ib, _ := params.NodeInbound()
				b, _ := json.Marshal(map[string]any{"inbounds": []any{ib}})
				return b
			}
			old := config()
			params.SiteName = n.Host
			params.LegacySNI = true
			updated := config()
			st.SetNodeLastGoodCfg(n.ID, string(old))
			const key = "site_migration_pending:a"
			if mode == "erase-vote" || mode == "ignore-active" {
				stmt := `CREATE TRIGGER erase_vote AFTER UPDATE ON settings BEGIN DELETE FROM settings WHERE key=NEW.key;END`
				if mode == "ignore-active" {
					stmt = `CREATE TRIGGER erase_active AFTER UPDATE OF tunnel_cfg ON nodes BEGIN UPDATE nodes SET last_good_cfg=OLD.last_good_cfg WHERE id=NEW.id;END`
				}
				if _, e := st.DB().Exec(stmt); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "refuse-marker" || mode == "refuse-clear" {
				stmt := `CREATE TRIGGER stop_marker BEFORE INSERT ON settings BEGIN SELECT RAISE(FAIL,'locked');END`
				if mode == "refuse-clear" {
					stmt = `CREATE TRIGGER stop_clear BEFORE DELETE ON settings BEGIN SELECT RAISE(FAIL,'locked');END`
				}
				if _, e := st.DB().Exec(stmt); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "rollback" {
				if _, e := st.DB().Exec(`CREATE TRIGGER stop_site BEFORE UPDATE OF tunnel_cfg ON nodes BEGIN SELECT RAISE(FAIL,'locked');END`); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			clientChecks := 0
			ops := siteMigrationOps{
				ip: netip.MustParseAddr("192.0.2.1"),
				read: func(_ context.Context, pending sitePending) ([]byte, error) {
					calls++
					if mode == "erase-vote" && pending.ID != "" {
						return nil, errors.New("ssh")
					}
					if mode == "crash" && pending.ID != "" {
						panic("master exited after remote commit")
					}
					if pending.ID != "" && (mode == "wrong-site" || mode == "stale" || mode == "tunnel-down") {
						return old, nil
					}
					if calls == 1 {
						return old, nil
					}
					if calls == 3 {
						if pending.ID == "" || pending.Candidate != siteHash(updated) {
							t.Error("readback without commit receipt check")
						}
						var active string
						if e := st.DB().QueryRow(`SELECT tunnel_cfg FROM nodes WHERE id='a'`).Scan(&active); e != nil || active != cfg || st.NodeLastGoodCfg(n.ID) != string(old) {
							t.Error("active config published before readback")
						}
						switch mode {
						case "readback-failed":
							return nil, errors.New("EOF")
						case "readback-drift":
							return append(updated, ' '), nil
						}
					}
					return updated, nil
				},
				probe: func(context.Context) error {
					clientChecks++
					if mode == "tunnel-down" && clientChecks > 1 {
						return errors.New("failed")
					}
					return nil
				},
				verify: func(context.Context, string) error {
					if mode == "wrong-site" {
						return errors.New("wrong page")
					}
					if mode == "stale" {
						_, _ = st.DB().Exec(`UPDATE nodes SET ssh_port=23111 WHERE id='a'`)
					}
					return nil
				},
				start: func(ctx context.Context, network, digest, operation string) *exec.Cmd {
					if mode == "refuse-marker" || st.GetSetting(key, "") == "" {
						t.Error("remote worker launched without durable intent")
					}
					if len(digest) != 64 || network != "xhttp" || mode == "other-id" || !strings.Contains(st.GetSetting(key, ""), operation) {
						t.Fatal("wrong migration")
					}
					return exec.CommandContext(ctx, "sh", "-ec", `read -r length; printf 'CAMO_VERIFY %064d\n' 0; read -r vote; test "$vote" = commit; test "$1" != lost; printf 'CAMO_READY %064d\n' 0`, "test", mode)
				},
			}
			run := func(ops siteMigrationOps) error {
				previous, pending, e := a.siteIntent(t.Context(), n.ID)
				if e != nil {
					return e
				}
				return a.runSiteMigration(t.Context(), target, previous, pending, nil, ops)
			}
			if mode == "crash" {
				func() {
					defer func() {
						if recover() != "master exited after remote commit" {
							t.Fatal("wrong interruption point")
						}
					}()
					_ = run(ops)
				}()
				err = errors.New("interrupted")
			} else {
				err = run(ops)
			}
			success := mode == "verified" || mode == "block-change"
			if (err == nil) != success {
				t.Fatalf("unexpected result %v", err)
			}
			var after string
			var port int
			if e := st.DB().QueryRow(`SELECT tunnel_cfg,ssh_port FROM nodes WHERE id='a'`).Scan(&after, &port); e != nil {
				t.Fatal(e)
			}
			if !success && (after != cfg || st.NodeLastGoodCfg(n.ID) != string(old)) {
				t.Fatal("premature save")
			}
			marker := st.GetSetting(key, "")
			if strings.Contains(marker, "fixture") || strings.Contains(marker, "12345678") || strings.Contains(marker, "id1") {
				t.Fatal("credentials in settings")
			}
			switch mode {
			case "verified", "block-change", "other-id", "refuse-marker", "wrong-site":
				if marker != "" {
					t.Fatal("unexpected pending operation")
				}
			case "lost", "readback-failed", "readback-drift", "rollback", "refuse-clear", "erase-vote", "ignore-active", "crash":
				if marker == "" {
					t.Fatal("untracked commit")
				}
			}
			if mode == "stale" && port != 23111 {
				t.Fatal("concurrent SSH change lost")
			}
			if mode == "lost" || mode == "readback-failed" {
				if err = st.Close(); err != nil {
					t.Fatal(err)
				}
				st, err = store.Open(db)
				if err != nil {
					t.Fatal(err)
				}
				a = New(st)
				if !SiteMigrationPending(st, n.ID) {
					t.Fatal("restart lost pending marker")
				}
				ops.start = func(context.Context, string, string, string) *exec.Cmd {
					t.Fatal("retried remote mutation")
					return nil
				}
				if mode == "readback-failed" {
					ops.read = func(context.Context, sitePending) ([]byte, error) { return old, nil }
					if err = run(ops); err == nil || SiteMigrationPending(st, n.ID) || st.NodeLastGoodCfg(n.ID) != string(old) {
						t.Fatalf("confirmed rollback not reconciled: %v", err)
					}
					return
				}
				verified := false
				ops.verify = func(_ context.Context, page string) error {
					if page != strings.Repeat("0", 64) {
						t.Fatal("lost expected HTTPS content")
					}
					verified = true
					return nil
				}
				for _, fault := range []string{"unreachable", "other-ip", "drift", "site", "tunnel", "bad-marker", ""} {
					attempt := ops
					switch fault {
					case "unreachable":
						attempt.read = func(context.Context, sitePending) ([]byte, error) { return nil, errors.New("ssh") }
					case "other-ip":
						attempt.ip = netip.MustParseAddr("192.0.2.2")
					case "drift":
						attempt.read = func(context.Context, sitePending) ([]byte, error) { return append(updated, ' '), nil }
					case "site":
						attempt.verify = func(context.Context, string) error { return errors.New("wrong page") }
					case "tunnel":
						attempt.probe = func(context.Context) error { return errors.New("tunnel down") }
					case "bad-marker":
						if e := st.SetSetting(key, "{}"); e != nil {
							t.Fatal(e)
						}
					}
					verified = false
					err = run(attempt)
					if fault != "" {
						current, e := a.camoNode(t.Context(), n.ID)
						if err == nil || e != nil || current != target || st.NodeLastGoodCfg(n.ID) != string(old) || !SiteMigrationPending(st, n.ID) {
							t.Fatalf("unsafe recovery: %s", fault)
						}
						if fault == "bad-marker" {
							if e := st.SetSetting(key, marker); e != nil {
								t.Fatal(e)
							}
						}
					} else if err != nil || !verified || SiteMigrationPending(st, n.ID) || st.NodeLastGoodCfg(n.ID) != string(updated) {
						t.Fatalf("lost commit not reconciled: %v", err)
					}
				}
			}
			if success {
				if !strings.Contains(after, `"siteName":"site.example.org"`) || !strings.Contains(after, `"unrelated":"keep"`) || st.NodeLastGoodCfg(n.ID) != string(updated) || clientChecks < 2 {
					t.Fatal("missing verification or persisted metadata")
				}
				next, e := a.camoNode(t.Context(), n.ID)
				if e != nil || next.eligible() != nil || !next.sharedSite() {
					t.Fatal("Doctor cannot check migrated node")
				}
				if mode == "block-change" {
					if a.protectWebPorts(n.ID, n.Host, 443, 443, tunnel.Hysteria2) == nil || a.protectWebPorts(n.ID, n.Host, 443, 8444, tunnel.TCPReality) == nil {
						t.Fatal("allowed breaking HTTPS")
					}
				}
			}
		})
	}
}

func TestSiteMigrationRetryDNS(t *testing.T) {
	provisionFixture(t, `printf '%s\n' "$*" >> "$TRACE"
case "$*" in
  *root@2001:db8::1*) echo '2001:db8::2 41000 2001:db8::1 22002';;
  *) echo '192.0.2.2 41000 192.0.2.1 22002';;
esac
test "$DENY" != yes`)
	n := camoTarget{id: "n", host: "site.example.org", ssh: 22002, port: 443, transport: "tcp-reality"}
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		name     string
		original netip.Addr
		ips      []netip.Addr
	}{
		{"AAAA-first", v4, []netip.Addr{v6, v4}},
		{"A-first", v6, []netip.Addr{v4, v6}},
		{"missing", v4, []netip.Addr{v6}},
		{"rejected", v6, []netip.Addr{v6, v4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trace := filepath.Join(t.TempDir(), "ssh")
			t.Setenv("TRACE", trace)
			t.Setenv("DENY", "")
			if tc.name == "rejected" {
				t.Setenv("DENY", "yes")
			}
			p := sitePending{ID: strings.Repeat("A", 26), Old: siteHash(nil), Node: n.siteIdentity("previous", tc.original)}
			ip, err := n.pinSite(t.Context(), "previous", p, func(_ context.Context, network, host string) ([]netip.Addr, error) {
				if network != "ip" || host != n.host {
					t.Fatal("wrong DNS lookup")
				}
				return tc.ips, nil
			})
			raw, e := os.ReadFile(trace)
			if tc.name == "missing" {
				if err == nil || ip.IsValid() || !os.IsNotExist(e) {
					t.Fatalf("missing original IP: %s %v, SSH: %s", ip, err, raw)
				}
				return
			}
			args := strings.TrimSpace(string(raw))
			checkPanelSSH(t, args, "-p 22002", "[site.example.org]:22002")
			if strings.Count(args, "root@") != 1 || !strings.Contains(args, "HostName="+tc.original.String()+" root@"+tc.original.String()+" ") {
				t.Fatalf("unexpected SSH target: %s", args)
			}
			if tc.name == "rejected" {
				if err == nil || ip.IsValid() {
					t.Fatal("accepted failed SSH")
				}
			} else if err != nil || ip != tc.original {
				t.Fatalf("got %s, %v", ip, err)
			}
		})
	}
}

func TestSiteMigrationProbe(t *testing.T) {
	p := tunnel.Params{Host: "site.example.org", Transport: tunnel.TCPReality, Port: 443, UUID: "id1", ShortID: "12345678", PublicKey: "pub"}
	ob, _ := p.MasterOutbound("n")
	ip := netip.MustParseAddr("192.0.2.1")
	legacy := map[string]any{"vnext": []any{map[string]any{"address": p.Host, "port": p.Port, "users": []any{map[string]any{"id": p.UUID, "encryption": "none", "flow": ""}}}}}
	for _, settings := range []any{ob["settings"], legacy} {
		ob["settings"] = settings
		raw, _ := json.Marshal(map[string]any{"outbounds": []any{ob}})
		for _, bad := range []string{"", "id1", "12345678", "cloudflare-dns.com", "site.example.org", "pub"} {
			b := string(raw)
			if bad != "" {
				b = strings.Replace(b, bad, "other", 1)
			}
			got, e := siteProbeOutbound([]byte(b), "n", p, ip)
			if (e == nil) != (bad == "") {
				t.Fatalf("%q: %v", bad, e)
			}
			ep, _ := got["settings"].(map[string]any)
			if e == nil && (!validPathOutbound(got) || ep["address"] != ip.String() || ep["id"] != p.UUID) {
				t.Error("not pinned")
			}
		}
	}
}
