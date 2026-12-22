package api

import (
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
)

// Real userspace peer; the remote node and its firewall are doubles.
func setupMTUCascade(t *testing.T, endpoint string) (*Server, *awgCascade, string) {
	t.Helper()
	if links, err := net.Interfaces(); err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Skip("requires an isolated network with only lo up")
	}
	st := testStoreAPI(t)
	s, master := setupAWGTransportFixture(t, st)
	const id = awgRegressionNode
	priv, _, err := amnezia.GenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, peer, err := amnezia.GenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	params, err := amnezia.GenParams()
	if err != nil {
		t.Fatal(err)
	}
	params.S4 = 23
	cfg := amnezia.ClientConfig{PrivKey: priv, PeerPubKey: peer, Endpoint: endpoint, Params: params}
	cli, err := amnezia.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = cli.Start(cfg); err != nil {
		t.Fatal(err)
	}
	c := &awgCascade{nodeID: id, running: true, client: cli, params: params, nodePort: 51821}
	cascadesMu.Lock()
	cascades[id] = c
	cascadesMu.Unlock()
	t.Cleanup(func() { s.stopAWGUsing(id, func(string) (string, error) { return "", nil }) })
	st.SetNodeMTU(id, 1280)
	return s, c, master
}

func applyCascadeMTU(t *testing.T, s *Server) (bool, string) {
	t.Helper()
	const id = awgRegressionNode
	rec := httptest.NewRecorder()
	s.setNodeMTU(rec, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(`{"id":"`+id+`","mtu":1220,"transport":"awg"}`)))
	if rec.Code != 202 {
		t.Fatalf("active AWG not selected: %d", rec.Code)
	}
	return pollApplyDone(t, id)
}

func mtuSSHTrace(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	trace := filepath.Join(dir, "called")
	t.Setenv("TRACE", trace)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	return trace
}

func TestMTUCascadeRejectsForeignEndpointBeforeSSH(t *testing.T) {
	for _, ep := range []string{"192.0.2.3:51821", "[2001:db8::2]:51821", "192.0.2.2:51822", "192.0.2.2:51821"} {
		t.Run(ep, func(t *testing.T) {
			s, c, _ := setupMTUCascade(t, ep)
			if ep == "192.0.2.2:51821" { // The endpoint may be temporary during a path switch.
				c.pathMu.Lock()
				defer c.pathMu.Unlock()
			}
			trace := mtuSSHTrace(t, `: > "$TRACE"; exit 1`)
			if failed, msg := applyCascadeMTU(t, s); !failed || !c.client.Running() || s.store.NodeMTU(c.nodeID) != 1280 {
				t.Fatal("unexpected restart or MTU change")
			} else if strings.Contains(msg, "UFW") {
				t.Fatal("endpoint mismatch reported as an SSH/firewall failure")
			}
			if _, err := os.Stat(trace); !os.IsNotExist(err) {
				t.Fatal("contacted SSH before checking the live endpoint")
			}
			if c.client.SetEndpointIP(netip.MustParseAddr("192.0.2.2")) == nil {
				t.Fatal("MTU preflight disabled roaming")
			}
		})
	}
}

func TestMTUCascadeRecheckBeforeStop(t *testing.T) {
	for _, ep := range []string{"192.0.2.3:51821", "192.0.2.2:51822"} {
		t.Run(ep, func(t *testing.T) {
			s, c, _ := setupMTUCascade(t, ep)
			// Simulate a peer that roamed during preflight.
			old := netip.MustParseAddrPort("192.0.2.2:51821")
			target, err := s.nodesAPI().AWGEnsureTunnelAccessAt(c.nodeID, "192.0.2.2", old)
			if err != nil {
				t.Fatal(err)
			}
			trace := mtuSSHTrace(t, `: > "$TRACE"; exit 1`)
			if _, err := s.restartMTUCascade(c, old, target, c, c.mtuOverride); err == nil || !c.client.Running() {
				t.Fatal("stopped a peer whose endpoint changed during preflight")
			}
			if _, err := os.Stat(trace); !os.IsNotExist(err) {
				t.Fatal("sent agent commands after endpoint change")
			}
		})
	}
}

func TestMTUCascadeStoppedDuringPreflight(t *testing.T) {
	s, c, _ := setupMTUCascade(t, "192.0.2.2:51821")
	ep, err := c.client.LiveEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	target, err := s.nodesAPI().AWGEnsureTunnelAccessAt(c.nodeID, "192.0.2.2", ep)
	if err != nil {
		t.Fatal(err)
	}
	s.stopAWGUsing(c.nodeID, func(string) (string, error) { return "", nil })
	trace := mtuSSHTrace(t, `: > "$TRACE"; exit 1`)
	if _, err := s.restartMTUCascade(c, ep, target, c, c.mtuOverride); err == nil {
		t.Fatal("accepted stale cascade")
	}
	if _, err := os.Stat(trace); !os.IsNotExist(err) {
		t.Fatal("tried to restart an independently stopped peer")
	}
}

func TestMTUCascadePinnedRollback(t *testing.T) {
	const endpoint = "192.0.2.2:51821"
	s, c, _ := setupMTUCascade(t, endpoint)
	_, pub, err := amnezia.GenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_PEER", pub)
	trace := mtuSSHTrace(t, `
case " $* " in *" -p 22 "*"HostKeyAlias=192.0.2.2 "*"StrictHostKeyChecking=yes "*"root@192.0.2.2 "*) ;; *) echo mismatch >> "$TRACE"; exit 1;; esac
case "$*" in
  *'ip -j addr show'*) echo inventory >> "$TRACE"; printf '%s\n' '192.0.2.1 23000 192.0.2.2 22' '[]';;
  *'ufw allow proto udp from 192.0.2.1 to 192.0.2.2 port 51821 '*) echo firewall >> "$TRACE";;
  *'"action":"stop"'*) echo stop >> "$TRACE";;
  *'"action":"start"'*'"port":51821'*)
    echo start >> "$TRACE"
    if [ ! -e "$TRACE.failed" ]; then : > "$TRACE.failed"; exit 1; fi
    printf '{"ok":true,"pub_key":"%s"}\n' "$TEST_PEER";;
  *) exit 1;;
esac`)
	failed, msg := applyCascadeMTU(t, s)
	got, _ := os.ReadFile(trace)
	if !failed || string(got) != "inventory\nfirewall\nstop\nstart\nstart\n" {
		t.Fatalf("expected one preflight and pinned rollback, got %q: %s", got, msg)
	}
	_, restored, err := s.activeNodeMTU(c.nodeID)
	if err != nil || restored == nil || restored == c || restored.params.MTU != 1280 || s.store.NodeMTU(c.nodeID) != 1280 {
		t.Fatalf("rollback did not restore cascade: %v, %s", err, msg)
	}
	if live, err := restored.client.LiveEndpoint(); err != nil || live.String() != endpoint {
		t.Fatalf("rollback endpoint %v: %v", live, err)
	}
	if failed, msg := applyCascadeMTU(t, s); failed {
		t.Fatal(msg)
	}
	_, applied, err := s.activeNodeMTU(c.nodeID)
	if err != nil || applied == nil || applied == restored || applied.params.MTU != 1220 || s.store.NodeMTU(c.nodeID) != 1280 {
		t.Fatalf("retry did not apply MTU: %v", err)
	}
	if live, err := applied.client.LiveEndpoint(); err != nil || live.String() != endpoint {
		t.Fatalf("retry endpoint %v: %v", live, err)
	}
	if applied.client.SetEndpointIP(netip.MustParseAddr("192.0.2.3")) == nil {
		t.Fatal("restart disabled roaming")
	}
}

func TestMTUCascadeOverHy2(t *testing.T) {
	s, c, master := setupMTUCascade(t, "192.0.2.2:51821")
	t.Setenv("TEST_BLOCK_UDP", "1")
	if failed, msg := applyCascadeMTU(t, s); !failed || !strings.Contains(msg, "51821/udp") {
		t.Fatalf("expected AWG firewall rejection: %s", msg)
	}
	if s.store.NodeMTU(c.nodeID) != 1280 || !c.client.Running() || awgRegressionOutbound(t, master)["protocol"] != "socks" {
		t.Fatal("failed preflight must preserve old cascade")
	}
	if _, err := os.Stat(os.Getenv("AWG_TEST_NODE")); !os.IsNotExist(err) {
		t.Fatal("rewrote inactive Xray node")
	}
}

func TestMTUStartupPreservesAWG(t *testing.T) {
	st := testStoreAPI(t)
	s, master := setupAWGTransportFixture(t, st)
	if _, err := st.DB().Exec(`UPDATE nodes SET tunnel='ws-tls', mtu=1340 WHERE id=?`, awgRegressionNode); err != nil {
		t.Fatal(err)
	}
	s.SyncNodeMTUs()
	if awgRegressionOutbound(t, master)["protocol"] != "socks" {
		t.Fatal("startup replaced AWG by inactive TCP")
	}
}
