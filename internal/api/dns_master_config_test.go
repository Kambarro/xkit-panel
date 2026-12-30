package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/amnezia/managedbridge"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/infra/conf"
)

func dnsMasterFixture(t *testing.T) (string, store.Inbound) {
	t.Helper()
	data, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(data), `cat > "$XRAY_DIR/config.json" << XEOF`)
	cfg, _, _ := strings.Cut(rest, "\nXEOF")
	var doc struct {
		Inbounds []struct {
			Stream json.RawMessage `json:"streamSettings"`
		}
	}
	if json.Unmarshal([]byte(cfg), &doc) != nil || len(doc.Inbounds) != 2 {
		t.Fatal("installer")
	}
	return cfg, store.Inbound{Tag: realityAnchorTag, Protocol: "vless", Port: 443, Enabled: true, Stream: string(doc.Inbounds[0].Stream)}
}

func TestDNSMasterManagedPolicy(t *testing.T) {
	writeClientGeoFiles(t)
	st := testStoreAPI(t)
	xc := startTestXray(t)
	s := NewServer(st, xc, "test", "example.invalid")
	s.SetController(balancer.NewController(st, xc))
	base, anchor := dnsMasterFixture(t)
	if !s.dnsDiskReady(t.Context(), []byte(base), anchor, nil) {
		t.Error("clean installer config rejected")
	}
	awg, err := st.GetAWGServer()
	if err != nil {
		t.Fatal(err)
	}
	awg.Managed = true
	if err := st.SaveAWGServer(*awg); err != nil {
		t.Fatal(err)
	}
	ips, _ := json.Marshal(append([]string{"geoip:ru"}, routing.RUAdditionalCIDRs...))
	policy := fmt.Sprintf(`{"type":"field","ruleTag":"xkit-awg-ru-ip","outboundTag":"direct","ip":%s,"inboundTag":["xkit-awg-managed"]},
	{"type":"field","ruleTag":"xkit-awg-ru-domain","outboundTag":"direct","domain":["geosite:category-ru","domain:.ru","domain:.su","domain:.xn--p1ai","full:2ip.io"],"sourceIP":["127.0.0.2/32"],"inboundTag":["xkit-awg-managed"]},
	{"type":"field","ruleTag":"xkit-awg-deny","outboundTag":"blackhole","inboundTag":["xkit-awg-managed"]},`, ips)
	cfg := strings.Replace(strings.Replace(base, "IPIfNonMatch", "AsIs", 1), `"rules":[`, `"rules":[`+policy, 1)
	var disk struct {
		Routing json.RawMessage `json:"routing"`
	}
	if err := json.Unmarshal([]byte(cfg), &disk); err != nil {
		t.Fatal(err)
	}
	plan, err := xray.ParseRoutingConfig(string(disk.Routing))
	if err != nil {
		t.Fatal(err)
	}
	if err := xc.ReplaceRules(t.Context(), plan.Rule, nil); err != nil {
		t.Fatal(err)
	}
	ready := func(raw string) bool { return s.dnsDiskReady(t.Context(), []byte(raw), anchor, nil) }
	if !ready(cfg) {
		t.Fatal("generated managed rules rejected")
	}
	awg.Enabled = true
	if err := st.SaveAWGServer(*awg); err != nil {
		t.Fatal(err)
	}
	if ready(cfg) {
		t.Error("enabled managed server without its bridge was accepted")
	}
	t.Run("hot-listener", func(t *testing.T) {
		if links, err := net.Interfaces(); err != nil || len(links) != 1 || links[0].Name != "lo" {
			t.Skip("isolated loopback only")
		}
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		must(err)
		m := &managedAWG{upstream: ln.Addr().(*net.TCPAddr).AddrPort(), password: randHex(16)}
		must(ln.Close())
		m.bridge, err = managedbridge.New(m.upstream, 1280, func(context.Context, netip.Addr) (managedbridge.Credentials, bool) {
			return managedbridge.Credentials{}, false
		})
		must(err)
		p, err := amnezia.GenParams()
		must(err)
		key, pub, err := amnezia.GenKeyPair()
		must(err)
		awg.PublicKey, awg.Port = pub, int(m.upstream.Port())
		must(st.SaveAWGServer(*awg))
		srv, err := amnezia.NewServer(amnezia.ServerConfig{PrivKey: key, Params: p, Port: awg.Port})
		must(err)
		must(srv.StartUserspace(m.bridge, nil))
		defer srv.Stop()
		s.awgMu.managed, s.awgMu.srv = m, srv
		defer func() { s.awgMu.managed, s.awgMu.srv = nil, nil }()
		must(xc.AddInbound(t.Context(), string(marshalJSONLogged(xray.ManagedAWGSOCKSInbound(m.upstream, m.password, nil)))))
		if !ready(cfg) {
			t.Fatal("managed bridge and listener rejected")
		}
		m.password = randHex(16)
		if ready(cfg) {
			t.Fatal("foreign listener on managed tag")
		}
		must(xc.RemoveInbound(t.Context(), xray.ManagedAWGInboundTag))
	})
	awg.Enabled = false
	if err := st.SaveAWGServer(*awg); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"xkit-awg-managed"`, `"127.0.0.2/32"`, `"domain:.su"`, `"xkit-awg-deny"`} {
		if ready(strings.Replace(cfg, bad, `"foreign"`, 1)) {
			t.Fatal("forged managed condition", bad)
		}
	}
	if err := st.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"changed.invalid"}}); err != nil {
		t.Fatal(err)
	}
	if ready(cfg) {
		t.Fatal("accepted stale policy while verifying DNS")
	}
}

func TestDNSMasterAWGCascade(t *testing.T) {
	s, c, stack := dnsCascade(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	serveCascadeDNS(t, stack, "1.1.1.1", cascadeAnswer)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	peer.Listener.Close()
	ln, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort("192.0.2.53:443"))
	must(err)
	peer.Listener = ln
	peer.StartTLS()
	defer peer.Close()
	c.socksLn, err = net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer c.socksLn.Close()
	c.socksPort = c.socksLn.Addr().(*net.TCPAddr).Port
	go c.socksServe()
	s.xray = startTestXray(t)
	s.SetController(balancer.NewController(s.store, s.xray))
	must(s.store.SetRoutingMode("solo"))
	nodes, err := s.store.AllNodesFull()
	must(err)
	base, anchor := dnsMasterFixture(t)
	ob := fmt.Sprintf(`{"tag":%q,"protocol":"socks","settings":{"address":"127.0.0.1","port":%d}}`, c.nodeID, c.socksPort)
	cfg := strings.Replace(base, `"protocol":"freedom"}],`, `"protocol":"freedom"},`+ob+`],`, 1)
	cfg = strings.Replace(cfg, "IPIfNonMatch", "AsIs", 1)
	var detour conf.OutboundDetourConfig
	must(json.Unmarshal([]byte(ob), &detour))
	out, err := detour.Build()
	must(err)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	_, err = s.xray.Handler.AddOutbound(ctx, &proxycmd.AddOutboundRequest{Outbound: out})
	must(err)
	probes := 0
	s.cascadeChecks.https = func(ctx context.Context, _ nodesapi.CascadeAttempt, dial func(context.Context, string) (net.Conn, error)) (time.Duration, error) {
		// net/http intentionally detaches the transport dial from the request
		// deadline. Use the same bounded attempt as CheckCascadeHTTPS.
		tr := &http.Transport{TLSClientConfig: peer.Client().Transport.(*http.Transport).TLSClientConfig, DisableKeepAlives: true, DialContext: func(_ context.Context, _, addr string) (net.Conn, error) { return dial(ctx, addr) }}
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/", nil)
		r, e := tr.RoundTrip(req)
		if e != nil {
			return 0, e
		}
		r.Body.Close()
		probes++
		return time.Millisecond, nil
	}
	if !s.dnsDiskReady(ctx, []byte(cfg), anchor, nodes) || probes != 1 {
		t.Fatalf("active SOCKS route not proven: %d", probes)
	}
	for _, bad := range []string{
		strings.Replace(cfg, ob, strings.Replace(ob, "127.0.0.1", "127.0.0.2", 1), 1),
		strings.Replace(cfg, ob, strings.Replace(ob, `"protocol"`, `"streamSettings":null,"protocol"`, 1), 1),
		strings.Replace(cfg, ob, strings.Replace(ob, fmt.Sprint(c.socksPort), "888", 1), 1),
		strings.Replace(cfg, ob, ob+","+ob, 1),
	} {
		if s.dnsDiskReady(ctx, []byte(bad), anchor, nodes) {
			t.Fatal("foreign SOCKS accepted")
		}
	}
	c.nodePub = "changed"
	if s.dnsDiskReady(ctx, []byte(cfg), anchor, nodes) {
		t.Fatal("changed peer accepted")
	}
	if probes != 1 {
		t.Fatal("contacted an unowned destination")
	}
}

func TestDNSMasterPendingProtectsOutbound(t *testing.T) {
	st := testStoreAPI(t)
	s, path := setupAWGTransportFixture(t, st)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("exit_dns_decision_v1:", "pending"); err != nil {
		t.Fatal(err)
	}
	if err := s.rewriteMasterOutbound(awgRegressionNode, nil); err == nil {
		t.Fatal("removed candidate outbound")
	}
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
		t.Fatal("candidate replaced")
	}
}

func TestDNSMasterInterruptedAWGStartup(t *testing.T) {
	if links, err := net.Interfaces(); err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Skip("isolated loopback only")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st := testStoreAPI(t)
	s, path := setupAWGTransportFixture(t, st)
	s.xray = startTestXray(t)
	s.SetController(balancer.NewController(st, s.xray))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	port := ln.Addr().(*net.TCPAddr).Port
	must(ln.Close())
	const id = awgRegressionNode
	ob := fmt.Sprintf(`{"tag":%q,"protocol":"socks","settings":{"address":"127.0.0.1","port":%d}}`, id, port)
	var detour conf.OutboundDetourConfig
	must(json.Unmarshal([]byte(ob), &detour))
	out, err := detour.Build()
	must(err)
	_, err = s.xray.Handler.AddOutbound(t.Context(), &proxycmd.AddOutboundRequest{Outbound: out})
	must(err)
	base, _ := dnsMasterFixture(t)
	raw := []byte(strings.Replace(base, `"protocol":"freedom"}],`, `"protocol":"freedom"},`+ob+`],`, 1))
	must(os.WriteFile(path, raw, 0600))
	before, err := os.Stat(path)
	must(err)
	tx := dnsCommit{store: st, after: store.ExitDNSPolicy{Master: []string{"9.9.9.9"}}}
	must(tx.prepare(store.ExitDNSProof{Op: strings.Repeat("B", 26), Old: fmt.Sprintf("%x", sha256.Sum256(raw)), Candidate: strings.Repeat("1", 64), Target: strings.Repeat("2", 64)}, ""))
	_, pub, err := amnezia.GenKeyPair()
	must(err)
	t.Setenv("TEST_PEER", pub)
	bin := t.TempDir()
	must(os.WriteFile(filepath.Join(bin, "ssh"), []byte(`#!/bin/sh
case "$*" in
  *"ip -j addr show"*) printf '%s\n' '192.0.2.1 23000 192.0.2.2 22' '[]' ;;
  *"ufw status verbose"*) exit 0 ;;
  *"9101/tunnel"*) printf '{"ok":true,"pub_key":"%s"}' "$TEST_PEER" ;;
  *) exit 1 ;;
esac
`), 0700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	defer s.stopAWGUsing(id, func(string) (string, error) { return "", nil })
	s.RestoreAWGCascades()
	ports, ok := s.dnsMasterSOCKS(t.Context())
	if !ok || ports[id] != port {
		t.Fatalf("startup lost saved SOCKS port: got %d want %d", ports[id], port)
	}
	c, err := lockAWGDNS(id)
	must(err)
	defer c.pathMu.Unlock()
	if !s.matchesAWGDNS(t.Context(), c) {
		t.Fatal("restored peer not registered")
	}
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
		t.Fatal("startup replaced evidence")
	}
}
