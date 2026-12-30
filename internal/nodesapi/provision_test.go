package nodesapi

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/crypto/ssh"
)

func provisionFixture(t *testing.T, ssh string) *store.Store {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for _, bin := range []string{"ssh", "scp"} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte("#!/bin/sh\n"+ssh), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", filepath.Join(dir, "trace"))
	return st
}

func fixturePanelKey(t *testing.T) {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "node_key")
	old := nodeSSHKey
	t.Cleanup(func() { nodeSSHKey = old })
	nodeSSHKey = func() string { return keyPath }
	t.Setenv("PANEL_KEY", keyPath)
	pub, err := ssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", ssh.MarshalAuthorizedKey(pub), 0600); err != nil {
		t.Fatal(err)
	}
}

// Match AddNode: a disabled row exists before the installer consults DNS.
// The SSH trace must still include key installation and independent verification.
func pendingBootstrapNode(t *testing.T, st *store.Store, port int) {
	t.Helper()
	if err := st.UpsertNode(store.Node{ID: "n", Name: "node", Host: "198.51.100.1", SSHPort: port, Port: 23456, Tunnel: "reality", Health: "provisioning"}); err != nil {
		t.Fatal(err)
	}
}

func TestProvisionWithoutNodeCannotWrite(t *testing.T) {
	st := provisionFixture(t, `case "$*" in *'echo OK; hostname'*) exit 0;; *) echo unexpected >> "$TRACE"; exit 1;; esac`)
	if New(st).provisionNode("n", "198.51.100.1", 2222, 23456, "reality", "root", "", "custom", "node", "auto") {
		t.Fatal("accepted missing installation row")
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) {
		t.Fatal("continued after the node disappeared")
	}
}

func TestProvisionRootKeyBootstrap(t *testing.T) {
	for _, mode := range []string{"custom", "password", "unknown-source", "install-failed"} {
		t.Run(mode, func(t *testing.T) {
			fixturePanelKey(t)
			t.Setenv("MODE", mode)
			st := provisionFixture(t, `
case "$*" in
 *'echo OK; hostname'*) case "$*" in *'StrictHostKeyChecking=accept-new'*) exit 0;; esac; exit 1;;
 *'StrictHostKeyChecking=yes'*) ;;
 *) echo unsafe >> "$TRACE"; exit 1;;
esac
case "$*" in
 *'ip -j addr'*) [ "$MODE" = unknown-source ] || echo '192.0.2.1 34567 10.1.1.1 2222'; echo '[]';;
 *authorized_keys*)
   case "$MODE:$*" in password:*'PubkeyAuthentication=no'*|*:'-'*'-i custom '*) ;; *) echo wrong-key >> "$TRACE";; esac
   case "$*" in *'from="192.0.2.1",restrict ssh-ed25519 '*) echo install >> "$TRACE";; *) echo unrestricted >> "$TRACE";; esac
   [ "$MODE" != install-failed ] || exit 1; echo KEY_OK;;
 *'id -u'*)
   [ -s "$TRACE" ] || exit 1
   case "$*" in *"-i $PANEL_KEY "*'root@198.51.100.1'*) echo verify >> "$TRACE"; echo OK;; esac;;
 *'MPTCP disable'*|*'xray-new'*)
   case "$*" in *"-i $PANEL_KEY "*) echo "${0##*/}" >> "$TRACE";; *) echo unsafe >> "$TRACE";; esac
   exit 1;;
esac`)
			pendingBootstrapNode(t, st, 2222)
			key, pass := "custom", ""
			if mode == "password" {
				key, pass = "", "fixture"
				if err := os.Symlink("ssh", filepath.Join(os.Getenv("PATH"), "sshpass")); err != nil {
					t.Fatal(err)
				}
			}
			New(st).provisionNode("n", "198.51.100.1", 2222, 23456, "reality", "root", pass, key, "node", "auto")
			trace, err := os.ReadFile(os.Getenv("TRACE"))
			want := "install\nverify\nssh\nscp\n"
			if mode == "unknown-source" {
				want = ""
			} else if mode == "install-failed" {
				want = "install\n"
			}
			if string(trace) != want || err != nil && !os.IsNotExist(err) {
				t.Fatalf("bootstrap: got %q want %q (%v)", trace, want, err)
			}
		})
	}
}

func TestProvisionRequiresConfirmedPanelKey(t *testing.T) {
	fixturePanelKey(t)
	st := provisionFixture(t, `
case "$*" in *'MPTCP disable'*|*'systemd-run'*|*'xray-new'*) echo mutation >> "$TRACE"; exit 1;; esac
case "$*" in *'ip -j addr'*) echo '192.0.2.1 34567 10.1.1.1 22'; echo '[]';; esac
for opt in 'IdentitiesOnly=yes' 'IdentityFile=none' 'IdentityAgent=none' 'ControlPath=none' 'PreferredAuthentications=publickey' 'BatchMode=yes' '-F /dev/null'; do
  case "$*" in *"$opt"*) ;; *) echo missing:$opt >> "$TRACE";; esac
done
case "$*" in *'authorized_keys'*) echo install >> "$TRACE"; echo KEY_OK; exit 0;; esac
case "$*" in *"-i $PANEL_KEY "*'root@198.51.100.1'*)
  case "$*" in *'StrictHostKeyChecking=yes'*) echo checked >> "$TRACE";; esac
  exit 1;;
esac
exit 0`)
	pendingBootstrapNode(t, st, 22)
	var msg string
	a := NewDeps(Deps{Store: st, ProvisionError: func(_, m string) { msg = m }})
	if a.provisionNode("n", "198.51.100.1", 22, 23456, "reality", "root", "", "custom", "node", "auto") {
		t.Fatal("accepted unconfirmed panel key")
	}
	trace, err := os.ReadFile(os.Getenv("TRACE"))
	if err != nil || !strings.HasSuffix(string(trace), "install\nchecked\n") || strings.Contains(string(trace), "mutation") || strings.Contains(string(trace), "missing") || !strings.Contains(msg, "ключ") {
		t.Fatalf("unsafe SSH bootstrap: trace=%q error=%q (%v)", trace, msg, err)
	}
}

func TestAddNodeImplicitRootDoesNotGrantPanelKey(t *testing.T) {
	fixturePanelKey(t)
	st := provisionFixture(t, `case "$*" in
 *'ip -j addr'*) echo '192.0.2.1 34567 10.1.1.1 2222'; echo '[]';;
 *authorized_keys*|*'MPTCP disable'*) echo mutation >> "$TRACE"; exit 1;;
 *'id -u'*) echo checked >> "$TRACE"; exit 1;;
esac`)
	done := make(chan string, 1)
	a := NewDeps(Deps{Store: st, ProvisionError: func(_, m string) { done <- m }})
	w := httptest.NewRecorder()
	a.AddNode(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"country":"DE","host":"198.51.100.1:2222","ssh_key":"custom"}`)))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	select {
	case msg := <-done:
		trace, err := os.ReadFile(os.Getenv("TRACE"))
		if err != nil || string(trace) != "checked\n" || !strings.Contains(msg, "root") {
			t.Fatalf("implicit grant: %q, error=%q (%v)", trace, msg, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("installation stuck")
	}
}

func TestAddNodeRejectsNonRootBeforeBootstrap(t *testing.T) {
	st := provisionFixture(t, "exit 1")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	a := NewDeps(Deps{Store: st, ProvisionError: func(_, _ string) { close(done) }})
	a.AddNode(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"country":"DE","host":"node.example.org","ssh_key":"custom","ssh_user":"other"}`)))
	if w.Code == 200 {
		<-done
	}
	nodes, err := st.AllNodesFull()
	if w.Code != 400 || !strings.Contains(w.Body.String(), "root") || len(nodes) != 0 || err != nil {
		t.Fatalf("status=%d nodes=%d err=%v", w.Code, len(nodes), err)
	}
}

func TestNewNodeUnavailableUntilOutbound(t *testing.T) {
	for _, mode := range []string{"early", "outbound", "ok", "disable", "bulk-disable", "site-ok", "site-fail", "stale-probe", "save-fail"} {
		t.Run(mode, func(t *testing.T) {
			st := provisionFixture(t, `case "$*" in
 *'publish-confirm'*) read -r size; [ "$size" -gt 0 ] || exit 1
   /bin/dd bs=1 count="$size" >/dev/null 2>&1 || exit 1
   echo "CAMO_VERIFY $DIGEST"; read -r answer; [ "$answer" = commit ] || exit 1
   echo "CAMO_READY $DIGEST";;
 *'ip -j addr'*) echo '192.0.2.1 34567 10.1.1.1 2222'; echo '[]';;
 *'command -v ss'*) [ "$MODE" != early ] || exit 1;;
 *'echo installed'*) echo installed;;
 *'xray x25519'*) echo 'PrivateKey: test'; echo 'Password: test';;
 *'systemctl is-active xray'*) echo dual;;
 *) echo OK;; esac`)
			t.Setenv("MODE", mode)
			read := func() store.Node {
				ns, err := st.AllNodesFull()
				if err != nil || len(ns) != 1 {
					t.Errorf("nodes: %v %v", ns, err)
					return store.Node{}
				}
				return ns[0]
			}
			done := make(chan bool, 1)
			a := NewDeps(Deps{Store: st, GetNode: func(string) *store.Node { n := read(); return &n },
				ProvisionError: func(_, _ string) { done <- false }, ProvisionDone: func(string) { done <- true },
			})
			checkPending := func() {
				n := read()
				if n.Enabled || n.Health == "alive" || len(balancer.ForecastSnapshot([]store.Node{n}, map[string]balancer.NodeLoad{}, store.BalancerSettings{})) != 0 {
					t.Errorf("node exposed before outbound: enabled=%v health=%s", n.Enabled, n.Health)
				}
			}
			host := "198.51.100.1"
			checks := 0
			if strings.HasPrefix(mode, "site-") {
				host = "node.example.org"
				if err := os.WriteFile(filepath.Join(customArchiveSite(t), "index.html"), []byte("site"), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("DIGEST", strings.Repeat("a", 64))
				pin, verify := pinInitialSite, verifyInitialSite
				t.Cleanup(func() { pinInitialSite, verifyInitialSite = pin, verify })
				pinInitialSite = func(n camoTarget, _ context.Context) (netip.Addr, string, error) {
					checkPending()
					return netip.MustParseAddr("192.0.2.3"), "", nil
				}
				verifyInitialSite = func(_ context.Context, domain, addr, digest string, _ *tls.Config) error {
					checkPending()
					checks++
					if domain != host || addr != "192.0.2.3:443" || digest != os.Getenv("DIGEST") {
						t.Error("site identity changed")
					}
					if mode == "site-fail" && checks == 2 {
						return errors.New("wrong site after restart")
					}
					return nil
				}
			}
			a.ProvisionStep = func(id string, step int, _ string) {
				if step == 1 {
					a.Toggle(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"`+id+`","enabled":true}`)))
					checkPending()
					a.BulkEnable(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(`{"ids":["`+id+`"],"enabled":true}`)))
				}
				checkPending()
			}
			a.RewriteMasterOutbound = func(id string, ob map[string]any) error {
				checkPending()
				if mode == "site-ok" && ob["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["serverName"] != "cloudflare-dns.com" {
					t.Error("phase one unexpectedly changed the transport SNI")
				}
				if mode == "site-fail" || mode == "site-ok" && checks != 2 {
					t.Error("outbound before site verification")
				}
				switch mode {
				case "stale-probe":
					if err := st.SetNodeHealth(id, "alive", 0); err != nil {
						t.Error(err)
					}
					return errors.New("outbound failed")
				case "save-fail":
					if _, err := st.DB().Exec(`CREATE TRIGGER reject_config BEFORE UPDATE OF tunnel_cfg ON nodes BEGIN SELECT RAISE(ABORT,'write failure'); END`); err != nil {
						t.Error(err)
					}
				case "outbound":
					return errors.New("outbound failed")
				case "disable":
					a.Toggle(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"`+id+`","enabled":false}`)))
				case "bulk-disable":
					a.BulkEnable(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(`{"ids":["`+id+`"],"enabled":false}`)))
				}
				return nil
			}
			a.MasterSnapshot = func() ([]byte, error) { checkPending(); return nil, nil }
			w := httptest.NewRecorder()
			a.AddNode(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"country":"DE","host":"`+host+`:2222","ssh_key":"custom"}`)))
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body)
			}
			select {
			case ok := <-done:
				n := read()
				if strings.HasPrefix(mode, "site-") && checks != 2 {
					t.Errorf("site checks=%d", checks)
				}
				if mode == "site-ok" && (!strings.Contains(n.TunnelCfg, `"siteManaged":true`) || strings.Contains(n.TunnelCfg, `"siteName"`)) {
					t.Error("phase one must remember the site without migrating the tunnel")
				}
				want := mode == "ok" || mode == "site-ok" || mode == "disable" || mode == "bulk-disable"
				if ok != want || n.Enabled != (mode == "ok" || mode == "site-ok") || want && (n.Health != "alive" || n.TunnelCfg == "") || !want && n.Health != "down" {
					t.Fatalf("ok=%v enabled=%v health=%s", ok, n.Enabled, n.Health)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("installation stuck")
			}
		})
	}
}

func TestLegacyProvisionRejectsManagedSiteBeforeSSH(t *testing.T) {
	for _, tc := range []struct {
		cfg       string
		duplicate bool
	}{
		{`{"siteName":"site.example.org","legacySNI":true}`, false},
		{`{"siteManaged":true}`, false},
		{`{"siteManaged":true}`, true},
	} {
		st := provisionFixture(t, `echo invoked >> "$TRACE"; exit 1`)
		n := store.Node{ID: "managed", Name: "site", Host: "site.example.org", Enabled: true, Health: "alive", SSHPort: 22002, Port: 443, Tunnel: "xhttp-reality", TunnelCfg: tc.cfg}
		if e := st.UpsertNode(n); e != nil {
			t.Fatal(e)
		}
		target := n
		if tc.duplicate {
			target = store.Node{ID: "other", Name: "other", Host: "Site.EXAMPLE.org", Enabled: true, Health: "alive", SSHPort: 2222, Port: 8443, Tunnel: "reality"}
			if e := st.UpsertNode(target); e != nil {
				t.Fatal(e)
			}
		}
		if New(st).ProvisionNode(target.ID, target.Name, "DE", target.Host, target.SSHPort, target.Port, "reality", "root", "", "custom", 1) {
			t.Fatal("legacy reprovision bypassed transactional retunnel")
		}
		if _, e := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(e) {
			t.Fatalf("attempted SSH before checking managed site for %s", target.ID)
		}
		got, e := New(st).camoNode(t.Context(), n.ID)
		if e != nil || got.config != n.TunnelCfg {
			t.Fatal("lost managed site", e)
		}
	}
}

func TestRetunnelFailurePreservesExistingState(t *testing.T) {
	st := provisionFixture(t, "exit 1")
	if err := st.UpsertNode(store.Node{ID: "old", Enabled: false, Health: "alive", TunnelCfg: "keep"}); err != nil {
		t.Fatal(err)
	}
	if New(st).ProvisionNode("old", "old", "DE", "198.51.100.1", 22, 23456, "reality", "root", "", "custom", 1) {
		t.Fatal("unexpected success")
	}
	nodes, err := st.AllNodesFull()
	if err != nil || len(nodes) != 1 || nodes[0].Enabled || nodes[0].Health != "alive" || nodes[0].TunnelCfg != "keep" {
		t.Fatal(nodes, err)
	}
}

func TestPendingDomainReachesCamoWithoutEnabling(t *testing.T) {
	st := provisionFixture(t, `case "$*" in
 *'ip -j addr'*) echo '192.0.2.1 34567 10.1.1.1 2222'; echo '[]';;
 *'xray-new'*) echo premature >> "$TRACE";;
 *) echo OK;; esac`)
	n := store.Node{ID: "new", Name: "example", Host: "node.example.org", SSHPort: 2222, Port: 8443, Tunnel: "reality", Health: "provisioning"}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	oldSource, oldGenerator := camoCustomSource, camoSitegenPath
	camoCustomSource = func() string { return "" }
	camoSitegenPath = filepath.Join(t.TempDir(), "missing")
	t.Cleanup(func() { camoCustomSource, camoSitegenPath = oldSource, oldGenerator })
	var msg string
	a := NewDeps(Deps{Store: st, ProvisionError: func(_, m string) { msg = m }})
	if a.provisionNode(n.ID, n.Host, n.SSHPort, n.Port, n.Tunnel, "root", "", "custom", n.Name, "legacy") {
		t.Fatal("accepted missing CAMO")
	}
	nodes, err := st.AllNodesFull()
	if !strings.Contains(msg, "camo_sitegen.py") || err != nil || len(nodes) != 1 || nodes[0].Health != "down" || nodes[0].Enabled {
		t.Fatalf("%q %v %v", msg, nodes, err)
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) {
		t.Fatal("premature tunnel installation")
	}
}
