package nodesapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestRememberVerifiedSiteWithoutChangingTransport(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const cfg = `{"uuid":"fixture","path":"/old","unrelated":"unchanged"}`
	if err = st.UpsertNode(store.Node{ID: "a", Name: "one", Host: "site.example.org", Tunnel: "hysteria2", Port: 443, SSHPort: 22002, TunnelCfg: cfg, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	n, err := a.camoNode(t.Context(), "a")
	if err != nil {
		t.Fatal(err)
	}
	if err = a.rememberSite(t.Context(), n); err != nil {
		t.Fatal(err)
	}
	next, err := a.camoNode(t.Context(), "a")
	if err != nil {
		t.Fatal(err)
	}
	if next.config != `{"uuid":"fixture","path":"/old","unrelated":"unchanged","siteManaged":true}` || next.sharedSite() || next.ssh != 22002 || next.port != 443 || next.transport != "hysteria2" {
		t.Fatal("wrong managed-site migration")
	}
	if err = a.rememberSite(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if err = a.rememberSite(t.Context(), n); err == nil {
		t.Fatal("stale config accepted")
	}
}

func TestPendingSiteBlocksMaintenance(t *testing.T) {
	st := provisionFixture(t, `echo invoked >> "$TRACE"; exit 1`)
	n := store.Node{ID: "pending", Host: "192.0.2.1", Name: "node", SSHPort: 22, Port: 443, Enabled: true, Tunnel: "xhttp-reality", TunnelCfg: `{}`}
	if e := st.UpsertNode(n); e != nil {
		t.Fatal(e)
	}
	if e := st.SetSetting("site_migration_pending:"+n.ID, "unconfirmed"); e != nil {
		t.Fatal(e)
	}
	a := New(st)
	for _, e := range []error{a.MigrateLegacySSH(n.ID), a.RepairNodeCamo(t.Context(), n.ID), a.ApplyTransport(n.ID, tunnel.TCPReality)} {
		if e == nil || !strings.Contains(e.Error(), "миграц") {
			t.Errorf("expected pending migration, got %v", e)
		}
	}
	if _, e := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(e) {
		t.Fatal("contacted node before reconciling migration")
	}
}

func TestSiteMigrationAvailability(t *testing.T) {
	n := store.Node{Host: "site.example.org", Port: 443, SSHPort: 22, Enabled: true, Tunnel: "xhttp-reality", TunnelCfg: `{"publicKey":"fixture","shortId":"abc123","uuid":"demo"}`}
	for _, tr := range []string{"xhttp-reality", "tcp-reality"} {
		for _, ssh := range []int{22, 32123} {
			n.Tunnel, n.SSHPort = tr, ssh
			if !SiteMigrationAvailable(n) {
				t.Errorf("missing explicit action: %s SSH %d", tr, ssh)
			}
		}
	}
	for _, change := range []func(*store.Node){
		func(v *store.Node) { v.Enabled = false }, func(v *store.Node) { v.Health = "provisioning" },
		func(v *store.Node) { v.Host = "192.0.2.1" }, func(v *store.Node) { v.Port = 8443 }, func(v *store.Node) { v.Tunnel = "hysteria2" },
		func(v *store.Node) { v.TunnelCfg = `{"siteName":"site.example.org"}` },
		func(v *store.Node) { v.TunnelCfg = `{"siteName":"elsewhere.example.org"}` }, func(v *store.Node) { v.TunnelCfg = `{` }, func(v *store.Node) { v.TunnelCfg = `{}` }, func(v *store.Node) { v.Host = "cloudflare-dns.com" },
	} {
		v := n
		change(&v)
		if SiteMigrationAvailable(v) {
			t.Errorf("unexpected action: %+v", v)
		}
	}
	for _, ssh := range []int{0, 80, 443, 8443, 65536} {
		v := n
		v.SSHPort = ssh
		if SiteMigrationAvailable(v) {
			t.Errorf("conflicting SSH %d", ssh)
		}
	}
	for _, port := range []int{443, 8443} {
		p := tunnel.Params{Host: n.Host, Port: port, Transport: tunnel.XHTTPReality}
		inheritSite(&p, `{"siteManaged":true}`)
		if p.SiteName != "" {
			t.Error("site management must not imply migration")
		}
	}
}

func TestMasterSiteIdentity(t *testing.T) {
	root := t.TempDir()
	index := filepath.Join(root, "index.html")
	if err := os.WriteFile(index, []byte("site"), 0644); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("site")) }))
	defer s.Close()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	cfg := &tls.Config{RootCAs: pool}
	for _, x := range []struct {
		name, domain, page string
		ok                 bool
	}{{"trusted", "example.com", "site", true}, {"wrong certificate", "wrong.invalid", "site", false}, {"wrong site", "example.com", "other", false}, {"empty", "example.com", "", false}} {
		if err := os.WriteFile(index, []byte(x.page), 0644); err != nil {
			t.Fatal(err)
		}
		if err := verifyMasterSite(context.Background(), x.domain, s.Listener.Addr().String(), root, cfg); (err == nil) != x.ok {
			t.Fatal(x.name, err)
		}
	}
}
func TestPreserveSiteOnTransport(t *testing.T) {
	for _, x := range []struct {
		cfg  string
		want bool
	}{{`{"siteName":"site.example.org","legacySNI":true}`, true}, {`{}`, false}, {`{"siteName":"other.invalid"}`, false}} {
		p := tunnel.Params{Host: "site.example.org", Port: 443, Transport: tunnel.XHTTPReality}
		inheritSite(&p, x.cfg)
		tc := map[string]any{}
		recordSite(tc, p)
		if (tc["siteName"] == p.Host && tc["legacySNI"] == true) != x.want {
			t.Fatal("wrong endpoint", tc)
		}
	}
}
