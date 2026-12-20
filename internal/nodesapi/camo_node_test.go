package nodesapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestCamoUDPAndIdentity(t *testing.T) {
	n := camoTarget{host: "web.example.org", port: 443, ssh: 22001, transport: "hysteria2"}
	if err := n.eligible(); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	cmd := n.command(ctx, netip.MustParseAddr("192.0.2.2"), "check")
	args := strings.Join(cmd.Args, " ")
	checkPanelSSH(t, args, "-p 22001", "[web.example.org]:22001")
	if strings.Count(args, "-F /dev/null") != 1 || strings.Count(args, "IdentityFile=none") != 1 {
		t.Fatal("CAMO must use the shared SSH policy only once")
	}
}

func TestCamoTwoPhase(t *testing.T) {
	for _, mode := range []string{"commit", "wrong-site", "lost", "changed", "premature"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			trace := filepath.Join(t.TempDir(), "sent")
			// The receiver reads the payload before waiting for a separate decision.
			cmd := exec.CommandContext(ctx, "/bin/sh", "-ec", `
 read -r size; test "$size" = 5; test "$(dd bs=1 count=5 2>/dev/null)" = 'hello'
 if [ "$MODE" = premature ];then echo "CAMO_READY $DIGEST";exit;fi
 echo "CAMO_VERIFY $DIGEST"
 if ! read -r action;then exit 1;fi
 printf '%s' "$action" > "$TRACE"
 if [ "$MODE" = lost ];then exit 1;fi
 if [ "$MODE" = changed ];then DIGEST=bad;fi
 echo "CAMO_READY $DIGEST"`)
			digest := strings.Repeat("a", 64)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "MODE=" + mode, "TRACE=" + trace, "DIGEST=" + digest}
			err := camoConfirm(ctx, cmd, []byte("hello"), func(_ context.Context, got string) error {
				if got != digest || mode == "wrong-site" {
					return fmt.Errorf("different site")
				}
				return nil
			})
			if (err == nil) != (mode == "commit") {
				t.Fatal(mode, err)
			}
			raw, _ := os.ReadFile(trace)
			if (string(raw) == "commit") != (mode != "wrong-site" && mode != "premature") {
				t.Fatal("wrong decision", string(raw))
			}
		})
	}
}

func TestCamoSyncSkipped(t *testing.T) {
	ok, done, skipped := camoSyncSummary([]CamoSyncResult{{OK: true}, {Skipped: true}})
	if !ok || done != 1 || skipped != 1 {
		t.Fatal(ok, done, skipped)
	}
	for _, rows := range [][]CamoSyncResult{{{Skipped: true}}, {{OK: true}, {Error: "failed"}}} {
		if valid, _, _ := camoSyncSummary(rows); valid {
			t.Fatal("false success")
		}
	}
}

func TestCamoSavedSSH(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, n := range []store.Node{{ID: "first", Host: "site.example.org", SSHPort: 23567, Port: 8443, Enabled: true}, {ID: "second", Host: "site.example.org", SSHPort: 45789, Port: 8443, Enabled: true}} {
		if err = st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	a := New(st)
	for _, tc := range []struct{ id, p string }{{"first", "23567"}, {"second", "45789"}} {
		n, e := a.camoNode(context.Background(), tc.id)
		if e != nil {
			t.Fatal(e)
		}
		c := n.command(t.Context(), netip.MustParseAddr("2001:db8:20::2"), "check")
		args := strings.Join(c.Args, " ")
		for _, s := range []string{"-p " + tc.p + " ", "HostKeyAlias=[site.example.org]:" + tc.p, "StrictHostKeyChecking=yes", "root@2001:db8:20::2"} {
			if !strings.Contains(args, s) {
				t.Fatal(s)
			}
		}
	}
	if _, err = st.DB().Exec(`UPDATE nodes SET ssh_port=0 WHERE id='first'`); err != nil {
		t.Fatal(err)
	}
	if _, e := a.camoNode(t.Context(), "first"); e == nil {
		t.Fatal("missing port must not fall back to 22")
	}
}
func TestCamoLegacyAndPortConflicts(t *testing.T) {
	for _, tr := range []string{"hysteria2", "hy2"} {
		if newNodePort("node.example.org", 22, 443, tr) != 443 || newNodePort("node.example.org", 443, 443, tr) != 0 {
			t.Errorf("%s: UDP/443 совместим с HTTPS, SSH/443 — нет", tr)
		}
	}
	if nodeHostAlias("Node.Example.org", 22) != "node.example.org" {
		t.Fatal("wrong legacy pin")
	}
	for _, x := range []struct {
		host            string
		ssh, port, want int
	}{{"node.example.org", 22, 0, 8443}, {"node.example.org", 8443, 0, 8444}, {"192.0.2.3", 22, 0, 443}, {"node.example.org", 31234, 31000, 31000}, {"node.example.org", 22, 443, 0}, {"node.example.org", 22, 80, 0}, {"node.example.org", 2222, 2222, 0}, {"node.example.org", 443, 0, 0}} {
		if got := newNodePort(x.host, x.ssh, x.port, "reality"); got != x.want {
			t.Errorf("%+v: %d", x, got)
		}
	}
	for _, bad := range []string{"localhost", "foo; echo bad", "x.example.org/../x", "-oProxyCommand=foo", "foo.127.0.0.1", "[::1]", "a..net", ".bad.example", "*.com"} {
		if camoDomainOK(bad) {
			t.Errorf("accepted %s", bad)
		}
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := New(st)
	if err = st.UpsertNode(store.Node{ID: "old", Host: "site.example.org", Port: 443, Tunnel: "reality", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	status, detail := a.CheckNodeCamo(t.Context(), "old")
	if status != "warn" || !strings.Contains(detail, "443") {
		t.Fatal(status, detail)
	}
	if err = a.RepairNodeCamo(t.Context(), "old"); err == nil {
		t.Fatal("must not touch occupied TCP 443")
	}
	n, err := a.camoNode(t.Context(), "old")
	if err != nil || n.ssh != 22 || n.port != 443 {
		t.Fatal(n, err)
	}
}
func TestCamoIndexProbe(t *testing.T) {
	page := "this is the published page"
	code := 200
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code); fmt.Fprint(w, page) }))
	defer s.Close()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	c := &tls.Config{RootCAs: pool}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(page)))
	for _, tc := range []struct {
		domain, body string
		status       int
		pass         bool
	}{{"example.com", page, 200, true}, {"example.com", "Welcome to nginx!", 200, false}, {"example.com", page, 302, false}, {"example.com", page, 503, false}, {"wrong.invalid", page, 200, false}} {
		page = tc.body
		code = tc.status
		err := verifyCamoHTTPS(t.Context(), tc.domain, s.Listener.Addr().String(), digest, c)
		if (err == nil) != tc.pass {
			t.Fatal(tc, err)
		}
		if err != nil {
			reason, ok := err.(interface{ CamoCode() string })
			if !ok || reason.CamoCode() == "" || strings.Contains(err.Error(), "wrong.invalid") {
				t.Errorf("unclassified or raw HTTPS refusal: %v", err)
			}
		}
	}
}
func TestLegacySSHSafety(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := New(st)
	trace := filepath.Join(dir, "trace")
	t.Setenv("TRACE", trace)
	t.Setenv("PATH", dir)
	if err = os.WriteFile(filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
echo "$*" >> "$TRACE"
exit 255
`), 0700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []int{23456, 22} {
		if err = st.UpsertNode(store.Node{ID: "legacy", Host: "192.0.2.2", Port: 443, SSHPort: p, Health: "alive", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if e := a.MigrateLegacySSH("legacy"); e == nil {
			t.Fatal("migration without verification")
		}
		n, _ := a.camoNode(t.Context(), "legacy")
		if n.ssh != p {
			t.Fatal("lost saved port")
		}
		log, _ := os.ReadFile(trace)
		if p != 22 && len(log) > 0 {
			t.Fatal("already migrated")
		}
		if p == 22 && (!strings.Contains(string(log), "-p 22 ") || !strings.Contains(string(log), "StrictHostKeyChecking=yes") || strings.Contains(string(log), "systemd-run")) {
			t.Fatal("unsafe SSH migration")
		}
	}
}
func TestCamoRefusesTransportTakeover(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := New(st)
	if err = st.UpsertNode(store.Node{ID: "n", Host: "site.example.org", Port: 8443, Tunnel: "reality", SSHPort: 23567, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	for _, port := range []int{443, 80, 23567} {
		r := httptest.NewRequest("POST", "/api/nodes/tunnel", strings.NewReader(fmt.Sprintf(`{"id":"n","port":%d}`, port)))
		rec := httptest.NewRecorder()
		a.UpdateTunnel(rec, r)
		if rec.Code != 409 || !(strings.Contains(rec.Body.String(), "SSH ноды") || strings.Contains(rec.Body.String(), "зарезервирован")) {
			t.Fatal(rec.Code, rec.Body.String())
		}
	}
}

// A real database from before migration 040 has no ssh_port. Reopening must
// not start a migration on a server or rewrite a previously saved custom port.
func TestUpgradeBeforeRandomSSH(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpsertNode(store.Node{ID: "before", Name: "Old VPS", Host: "192.0.2.9", Port: 443, Enabled: true, Health: "alive", Tunnel: "reality", TunnelCfg: `{"test":true}`}); err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB().Exec(`ALTER TABLE nodes DROP COLUMN ssh_port`); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{22, 23456} {
		st, err = store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		n, err := New(st).camoNode(t.Context(), "before")
		if err != nil || n.ssh != want || n.port != 443 || n.transport != "reality" {
			t.Fatal(n, err)
		}
		var config string
		if err = st.DB().QueryRow(`SELECT tunnel_cfg FROM nodes WHERE id='before'`).Scan(&config); err != nil || config != `{"test":true}` {
			t.Fatal(config, err)
		}
		if _, err = st.DB().Exec(`UPDATE nodes SET ssh_port=23456 WHERE id='before'`); err != nil {
			t.Fatal(err)
		}
		if err = st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
