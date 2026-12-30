package api

import (
	"bytes"
	"context"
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
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/miekg/dns"
)

// Private netns: only lo (+192.0.2.1/32), private resolv.conf (127.0.0.1),
// TLS fixture for node.example and both primary targets, short private TMPDIR.
func TestDNSPathIsolated(t *testing.T) {
	if os.Getenv("XKIT_DNS_PATH_NETNS") != "yes" {
		t.Skip("requires isolated DNS and Xray fixtures")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not isolated")
	}
	var calls atomic.Int32
	var noData atomic.Bool
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		m := new(dns.Msg).SetReply(q)
		if len(q.Question) != 1 || q.Question[0].Name != "node.example." {
			t.Error("unexpected DNS name")
			return
		}
		if noData.Load() {
			m.RecursionAvailable = true
			if err := w.WriteMsg(m); err != nil {
				t.Error(err)
			}
			return
		}
		if q.Question[0].Qtype == dns.TypeAAAA && w.LocalAddr().Network() == "udp" {
			m.Truncated = true
		} else {
			rrs := []string{"NODE.example. 28 IN CNAME test.example.", "Test.example. 60 IN A 192.0.2.2", "test.example. 30 IN A 192.0.2.1", "foreign.example. 1 IN A 192.0.2.3"}
			if q.Question[0].Qtype == dns.TypeAAAA {
				rrs = []string{"node.example. 900 IN AAAA 2001:db8::1"}
			}
			for _, line := range rrs {
				rr, err := dns.NewRR(line)
				if err != nil {
					t.Error(err)
					return
				}
				m.Answer = append(m.Answer, rr)
			}
		}
		if err := w.WriteMsg(m); err != nil {
			t.Error(err)
		}
	})
	for _, network := range []string{"tcp", "udp"} {
		ready := make(chan struct{})
		srv := dns.Server{Addr: "127.0.0.1:53", Net: network, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				t.Error(err)
			}
		}()
		select {
		case <-ready:
		case <-time.After(time.Second):
			t.Fatal("DNS not ready")
		}
		defer srv.Shutdown()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	for _, tc := range []struct {
		family, ip string
		ttl        time.Duration
		count      int
	}{{"ipv4", "192.0.2.1", 28 * time.Second, 2}, {"ipv6", "2001:db8::1", 300 * time.Second, 1}} {
		start := time.Now()
		answers := resolveDNSPath(ctx, "node.example", tc.family)
		if len(answers) != tc.count || answers[tc.ip].Before(start.Add(tc.ttl)) || answers[tc.ip].After(time.Now().Add(tc.ttl)) {
			t.Fatalf("%s: %v", tc.family, answers)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("expected UDP and TC→TCP, got %d queries", calls.Load())
	}
	cert, e := tls.LoadX509KeyPair("/run/cert", "/run/key")
	if e != nil {
		t.Fatal(e)
	}
	var hits atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != r.Host || r.URL.Path != "/generate_204" {
			t.Error("unexpected target")
			w.WriteHeader(400)
			return
		}
		hits.Add(1)
		w.WriteHeader(204)
	}))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	target.StartTLS()
	defer target.Close()
	s, owner := newAPITestServer(t)
	port, e := nodesapi.FreeTCPPort()
	if e != nil {
		t.Fatal(e)
	}
	p := tunnel.Params{Host: "node.example", Port: port, Transport: tunnel.WSTLS, SNI: "node.example", UUID: "11111111-2222-4333-8444-555555555555", TLSCert: "/run/cert", TLSKey: "/run/key"}
	n := store.Node{ID: "path-netns", Host: p.Host, Port: p.Port, Enabled: true, Tunnel: string(p.Transport), TunnelCfg: `{"sni":"node.example","uuid":"` + p.UUID + `"}`}
	if e = s.store.UpsertNode(n); e != nil {
		t.Fatal(e)
	}
	pref, _ := json.Marshal(pathPreference{Mode: "ipv4", Active: "ipv4", Host: n.Host, Transport: n.Tunnel, Port: n.Port})
	if e = s.store.SetSetting(pathKey(n.ID), string(pref)); e != nil {
		t.Fatal(e)
	}
	in, e := p.NodeInbound()
	if e != nil {
		t.Fatal(e)
	}
	in["listen"] = "192.0.2.1"
	redirect := map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": target.Listener.Addr().String(), "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}
	config, _ := json.Marshal(map[string]any{"inbounds": []any{in}, "outbounds": []any{redirect}})
	node := exec.CommandContext(ctx, "/usr/local/bin/xray", "run", "-config", "stdin:")
	node.Stdin = bytes.NewReader(config)
	if e = node.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { node.Process.Kill(); node.Wait() }()
	time.Sleep(150 * time.Millisecond)
	ob, e := p.MasterOutbound(n.ID)
	if e != nil {
		t.Fatal(e)
	}
	tlsSettings := ob["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	tlsSettings["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))
	s.cascadeChecks = &cascadeChecks{check: nodesapi.CheckCascade, snapshot: func(context.Context) ([]byte, error) { return json.Marshal(map[string]any{"outbounds": []any{ob}}) }}
	post := func(action string) dnsPathReport {
		r := migrationRequest(`{"id":"path-netns","action":"` + action + `"}`)
		owner(r)
		w := httptest.NewRecorder()
		s.nodeDNSPath(w, r)
		var report dnsPathReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return report
	}
	if got := post("refresh"); got.State != "ready" || len(got.Entries) != 1 || got.Entries[0].IP != "192.0.2.1" || hits.Load() != 1 {
		t.Fatalf("refresh: %+v hits=%d", got, hits.Load())
	}
	if got := post("status"); got.State != "ready" || calls.Load() != 4 || hits.Load() != 1 || s.pathSlot(n.ID).endpoint != "" {
		t.Fatalf("status: %+v DNS=%d HTTPS=%d", got, calls.Load(), hits.Load())
	}
	noData.Store(true)
	if got := post("refresh"); len(got.Entries) != 0 || got.State != "unavailable" {
		t.Fatalf("NODATA retained lease: %+v", got)
	}
	noData.Store(false)
	tlsSettings["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256([]byte("wrong")))
	if got := post("refresh"); len(got.Entries) != 0 || got.State != "unavailable" || hits.Load() != 1 {
		t.Fatalf("untrusted pin: %+v", got)
	}
}
