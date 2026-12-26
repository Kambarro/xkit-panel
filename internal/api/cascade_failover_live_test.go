package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xray"
)

// The fixture is only safe with private mounts, PID and network namespaces.
// A different HTTP responder behind each node proves the actual client exit.
func TestCascadeFailoverLive(t *testing.T) { testCascadeLive(t, false) }
func TestCascadeRecoveryLive(t *testing.T) { testCascadeLive(t, true) }

func testCascadeLive(t *testing.T, recovery bool) {
	if os.Getenv("XKIT_CASCADE_NETNS") != "yes" {
		t.Skip("run scripts/test-cascade-failover.sh")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" || os.Getppid() != 1 {
		t.Fatal("not in isolated lab")
	}
	if _, err := os.Stat("/usr/local/etc/xray/.cascade-lab"); err != nil {
		t.Fatal("private mounts missing")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	type obj = map[string]any
	encode := func(v any) []byte { b, e := json.Marshal(v); must(e); return b }
	run := func(cfg []byte) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), "/usr/local/bin/xray", "run", "-config", "stdin:")
		cmd.Stdin = bytes.NewReader(cfg)
		must(cmd.Start())
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd
	}
	cert, e := tls.LoadX509KeyPair("/run/cert", "/run/key")
	must(e)
	writeClientGeoFiles(t)
	st := testStoreAPI(t)
	bs := st.BalancerSettings()
	bs.ProbeSec = 5
	bs.ProbeTimeoutSec = 2
	bs.FailsToDown = 3
	bs.ReevalSec = 120
	if recovery {
		bs.ProbeSec, bs.ReevalSec, bs.EnforceSec, bs.ProbeTimeoutSec = 15, 30, 60, 5
	}
	must(st.SetBalancerSettings(bs))
	var primarySitesDown atomic.Bool
	primarySitesDown.Store(!recovery)
	var outs = []any{obj{"protocol": "freedom", "tag": "direct"}, obj{"protocol": "blackhole", "tag": "blackhole"}}
	for i, id := range []string{"node-primary", "node-backup"} {
		control := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "detectportal.firefox.com" && r.TLS.ServerName == r.Host && r.Method == "GET" && r.RequestURI == "/success.txt" {
				fmt.Fprint(w, "success\n")
				return
			}
			if r.TLS.ServerName != r.Host || r.URL.Path != "/generate_204" {
				t.Error("invalid control request")
				http.Error(w, "denied", 400)
				return
			}
			switch r.Host {
			case "connectivitycheck.gstatic.com":
				w.WriteHeader(503)
			case "cp.cloudflare.com":
				if primarySitesDown.Load() {
					w.WriteHeader(503)
					return
				}
				w.WriteHeader(204)
			default:
				t.Error("unexpected destination")
				w.WriteHeader(403)
			}
		}))
		control.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		control.StartTLS()
		defer control.Close()
		website := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, id) }))
		defer website.Close()
		p := tunnel.Params{Host: fmt.Sprintf("127.0.0.%d", 2+i), Port: 443, Transport: tunnel.Hysteria2, SNI: "node.invalid", TLSCert: "/run/cert", TLSKey: "/run/key", Hy2Pass: rand.Text(), Hy2Obfs: rand.Text()}
		in, e := p.NodeInbound()
		must(e)
		in["listen"] = p.Host
		ob, e := p.MasterOutbound(id)
		must(e)
		ob["streamSettings"].(obj)["tlsSettings"].(obj)["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))
		redirect := func(tag string, server *httptest.Server) obj {
			return obj{"tag": tag, "protocol": "freedom", "settings": obj{"redirect": server.Listener.Addr().String(), "finalRules": []any{obj{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}
		}
		run(encode(obj{"inbounds": []any{in}, "outbounds": []any{redirect("control", control), redirect("web", website)}, "routing": obj{"rules": []any{obj{"type": "field", "port": "80", "outboundTag": "web"}}}}))
		outs = append(outs, ob)
		must(st.UpsertNode(store.Node{ID: id, Name: id, Host: "management.invalid", Port: 443, Tunnel: string(p.Transport), Country: "DE", CountryCode: 1, Priority: i + 1, Enabled: true, Health: "alive"}))
	}
	const email = "customer@example.invalid"
	id := newUUID()
	must(st.UpsertClient(store.Client{UUID: id, Email: email, SubID: rand.Text(), Name: "Lab", Enabled: true, Country: "DE", CountryCode: 1}))
	endpoint := fmt.Sprintf("127.0.0.1:%d", wirePort(t))
	port := wirePort(t)
	config := encode(obj{"api": obj{"listen": endpoint, "tag": "api", "services": []string{"HandlerService", "StatsService", "RoutingService"}}, "stats": obj{}, "inbounds": []any{obj{"tag": "vless-in", "listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": obj{"decryption": "none", "clients": []any{obj{"id": id, "email": email}}}}}, "outbounds": outs, "routing": obj{"rules": []any{obj{"type": "field", "port": "0-65535", "outboundTag": "direct"}}}})
	must(os.WriteFile(masterConfigPath, config, 0600))
	master := run(config)
	xc, err := xray.Dial(endpoint)
	must(err)
	defer xc.Close()
	ctrl := balancer.NewController(st, xc)
	s := NewServer(st, xc, "lab", "master.invalid")
	s.SetController(ctrl)
	ctx, stop := context.WithTimeout(t.Context(), 78*time.Second)
	defer stop()
	time.Sleep(500 * time.Millisecond)
	_, err = ctrl.PushAssignment(ctx, email, "DE")
	must(err)
	client := startClientFromJSON(t, string(encode(obj{"inbounds": []any{obj{"listen": "127.0.0.1", "port": wirePort(t), "protocol": "socks"}}, "outbounds": []any{obj{"protocol": "vless", "settings": obj{"address": "127.0.0.1", "port": port, "id": id, "encryption": "none"}}}})))
	fetch := func() string {
		code, body, e := socksGET(client, "http://fixture.invalid/", 2*time.Second)
		if e != nil || code != 200 {
			return ""
		}
		return body
	}
	if exit := fetch(); exit != "node-primary" {
		t.Fatal("initial client exit", exit)
	}
	t.Log("client on primary; starting background controller")
	if recovery {
		_, err = st.DB().Exec(`UPDATE nodes SET health='down',health_fails=3 WHERE id='node-backup'`)
		must(err)
	}
	started := time.Now()
	ctrl.Start(ctx)
	defer ctrl.Stop()
	wait := func(what string, fn func() bool) {
		t.Helper()
		for !fn() {
			select {
			case <-ctx.Done():
				t.Fatal("timeout:", what)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	if recovery {
		// Reproduce the 15/30/60 collision with both real HTTPS paths. At 60s
		// force a short writer ahead of both readers as well as the normal timers.
		for tick := 1; tick <= 4; tick++ {
			at := started.Add(time.Duration(tick) * 15 * time.Second)
			if tick == 4 {
				time.Sleep(time.Until(at.Add(-80 * time.Millisecond)))
				xc.LockRules()
				time.Sleep(150 * time.Millisecond)
				xc.UnlockRules()
			}
			time.Sleep(time.Until(at.Add(6 * time.Second)))
			for _, id := range []string{"node-primary", "node-backup"} {
				var total, verified int
				must(st.DB().QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE ok=1 AND latency_ms>0) FROM node_samples WHERE node_id=?`, id).Scan(&total, &verified))
				n := s.getNode(id)
				if n == nil {
					t.Fatal("missing node", id)
				}
				status := ctrl.ProbeStatus(*n)
				t.Logf("slot=%ds node=%s verified=%d/%d health=%s recovery=%d skip=%s", 15*tick, id, verified, total, n.Health, status.Recovery, status.Skip)
				if total != tick || verified != tick || n.HealthFails != 0 || status.Skip != "" {
					t.Fatal("lost or duplicate sample", id)
				}
				wantHealth, wantRecovery := "alive", 0
				if id == "node-backup" && tick < 3 {
					wantHealth, wantRecovery = "down", tick
				}
				if n.Health != wantHealth || status.Recovery != wantRecovery {
					t.Fatal("wrong recovery threshold", id)
				}
			}
		}
		must(master.Process.Signal(syscall.Signal(0)))
		if fetch() != "node-primary" {
			t.Fatal("client moved on recovery")
		}
		return
	}
	// Both primary sites fail for the full DOWN threshold. Require fresh client
	// connections through the actual master, not merely a successful test dial.
	for tick := 1; tick <= bs.FailsToDown; tick++ {
		for _, name := range []string{"node-primary", "node-backup"} {
			wait("control outage", func() bool {
				var total int
				must(st.DB().QueryRow(`SELECT COUNT(*) FROM node_samples WHERE node_id=?`, name).Scan(&total))
				return total >= tick
			})
			if n := s.getNode(name); n == nil || n.Health != "alive" || n.HealthFails != 0 {
				t.Fatalf("healthy %s penalized during two-site outage at round %d", name, tick)
			}
		}
		route, err := xc.TestRoute(ctx, "vless-in", email)
		must(err)
		if route.GetOutboundTag() != "node-primary" || fetch() != "node-primary" {
			t.Fatal("false DOWN blocked client")
		}
	}
	t.Log("both control sites unavailable; third verified, real client stayed on primary")
	primarySitesDown.Store(false)
	wait("authenticated baseline on both nodes", func() bool {
		var count int
		must(st.DB().QueryRow(`SELECT COUNT(DISTINCT node_id) FROM node_samples WHERE ok=1 AND latency_ms>0`).Scan(&count))
		return count == 2
	})
	// This table exists only in the throwaway namespace created by the script.
	nft := func(rule string) {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = bytes.NewBufferString(rule + "\n")
		must(cmd.Run())
	}
	nft("add rule ip cascade_lab output ip daddr 127.0.0.2 udp dport 443 counter drop")
	if fetch() != "" {
		t.Fatal("client unexpectedly bypassed the failed primary")
	}
	wait("automatic switch", func() bool {
		a, e := st.GetAssignment(email, "DE")
		return e == nil && a != nil && a.NodeID == "node-backup"
	})
	route, e := xc.TestRoute(ctx, "vless-in", email)
	must(e)
	if route.GetOutboundTag() != "node-backup" || fetch() != "node-backup" {
		t.Fatal("runtime exit not changed")
	}
	var count int
	must(st.DB().QueryRow(`SELECT COUNT(*) FROM node_samples WHERE node_id='node-primary' AND ok=0 AND latency_ms=0`).Scan(&count))
	if count < 3 {
		t.Fatal("switched without confirmations")
	}
	t.Log("one-way UDP loss: assignment, TestRoute and client exit agree on backup")
	nft("flush chain ip cascade_lab output")
	wait("stable recovery", func() bool { n := s.getNode("node-primary"); return n != nil && n.Health == "alive" })
	must(master.Process.Signal(syscall.Signal(0)))
	if fetch() != "node-backup" {
		t.Fatal("sticky client moved back")
	}
	t.Log("primary recovered, backup retained; same master process")
}
