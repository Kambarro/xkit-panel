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

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xray"
	"golang.org/x/net/dns/dnsmessage"
)

// Run with a private resolv.conf (only 127.0.0.8, timeout:4, attempts:1).
func TestDNSHealthLegacyIsolated(t *testing.T) {
	if os.Getenv("XKIT_HEALTH_NETNS") != "yes" {
		t.Skip("requires an isolated resolver and Xray")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not isolated")
	}
	if _, err := os.Stat("/usr/local/etc/xray/.cascade-lab"); err != nil {
		t.Fatal("private config mount missing")
	}
	var resolve atomic.Bool
	dns, err := net.ListenPacket("udp4", "127.0.0.8:53")
	if err != nil {
		t.Fatal(err)
	}
	var questions, unexpected atomic.Int32
	done := make(chan struct{})
	defer func() { dns.Close(); <-done }()
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, src, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != "vpn.example.org." {
				unexpected.Add(1)
				continue
			}
			questions.Add(1)
			if !resolve.Load() {
				continue
			}
			q := msg.Questions[0]
			msg.Response = true
			msg.RecursionAvailable = true
			if q.Type == dnsmessage.TypeA {
				msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 2}}}}
			}
			b, err := msg.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := dns.WriteTo(b, src); err != nil {
				return
			}
		}
	}()
	type obj = map[string]any
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	run := func(cfg []byte) {
		cmd := exec.CommandContext(t.Context(), "/usr/local/bin/xray", "run", "-config", "stdin:")
		cmd.Stdin = bytes.NewReader(cfg)
		must(cmd.Start())
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	cert, err := tls.LoadX509KeyPair("/run/cert", "/run/key")
	must(err)
	st := testStoreAPI(t)
	params := tunnel.Params{Host: "127.0.0.2", Port: 8443, Transport: tunnel.Hysteria2, SNI: "node.invalid", Hy2Pass: "fixture", TLSCert: "/run/cert", TLSKey: "/run/key"}
	in, err := params.NodeInbound()
	must(err)
	in["listen"] = params.Host
	var outs []any
	for _, id := range []string{"numeric", "domain"} {
		must(st.UpsertNode(store.Node{ID: id, Host: "ssh.example.org", Port: params.Port, Tunnel: string(params.Transport), Enabled: true, Health: "unverified"}))
		if id == "domain" {
			params.Host = "vpn.example.org"
		}
		ob, err := params.MasterOutbound(id)
		must(err)
		ob["streamSettings"].(obj)["tlsSettings"].(obj)["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))
		outs = append(outs, ob)
	}
	endpoint := fmt.Sprintf("127.0.0.1:%d", wirePort(t))
	cfg, err := json.Marshal(obj{"api": obj{"listen": endpoint, "tag": "api", "services": []string{"HandlerService"}}, "outbounds": outs})
	must(err)
	must(os.WriteFile(masterConfigPath, cfg, 0600))
	run(cfg)
	xc, err := xray.Dial(endpoint)
	must(err)
	defer xc.Close()
	s := NewServer(st, xc, "lab", "master.invalid")
	s.SetController(balancer.NewController(st, xc))
	time.Sleep(300 * time.Millisecond)
	check := func(id string, known, ok bool, skip string) [32]byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		n := s.getNode(id)
		if n == nil {
			t.Fatal("missing node")
		}
		got := s.observeNodePath(ctx, *n)
		if got.Known != known || got.OK != ok || (got.RTT > 0) != ok || got.Skip != skip || unexpected.Load() != 0 {
			t.Fatalf("%s: observation=%+v unexpected queries=%d", id, got, unexpected.Load())
		}
		t.Logf("%s known=%v ok=%v skip=%q endpoint questions=%d", id, known, ok, skip, questions.Load())
		return got.Route
	}
	// An unreachable numeric peer is a real failure even with broken SSH DNS.
	check("numeric", true, false, "")
	if questions.Load() != 0 {
		t.Fatal("DNS used for numeric endpoint")
	}
	route := check("domain", false, false, "dns_endpoint")
	if questions.Load() == 0 || route == [32]byte{} {
		t.Fatal("no endpoint evidence")
	}
	resolve.Store(true)
	check("domain", true, false, "") // DNS works, but there is still no peer.
	control := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != r.Host || r.URL.Path != "/generate_204" {
			http.Error(w, "unexpected request", 400)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	control.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	control.StartTLS()
	defer control.Close()
	out := obj{"protocol": "freedom", "settings": obj{"redirect": control.Listener.Addr().String(), "finalRules": []any{obj{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}
	node, err := json.Marshal(obj{"inbounds": []any{in}, "outbounds": []any{out}})
	must(err)
	run(node)
	time.Sleep(300 * time.Millisecond)
	if got := check("domain", true, true, ""); got != route {
		t.Fatal("domain identity changed")
	}
	resolve.Store(false)
	check("numeric", true, true, "")
	check("domain", false, false, "dns_endpoint")
}
