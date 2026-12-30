package api

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/miekg/dns"
)

// Both DNS transports terminate inside the peer, not on the host network.
func dnsCascade(t *testing.T) (*Server, *awgCascade, *netstack.Net) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(err)
	port := udp.LocalAddr().(*net.UDPAddr).Port
	must(udp.Close())
	priv, _, err := amnezia.GenKeyPair()
	must(err)
	key, pub, err := amnezia.GenKeyPair()
	must(err)
	params, err := amnezia.GenParams()
	must(err)
	params.MTU = 1280
	node, err := amnezia.NewServer(amnezia.ServerConfig{PrivKey: priv, Port: port, Params: params})
	must(err)
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")}, nil, 1280)
	must(err)
	must(node.StartUserspace(tun, []amnezia.Peer{{PublicKey: pub, Address: "10.9.0.2/32"}}))
	t.Cleanup(node.Stop)
	cfg := amnezia.ClientConfig{PrivKey: key, PeerPubKey: node.PubKey(), Params: params, Endpoint: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	client, err := amnezia.NewClient(cfg)
	must(err)
	must(client.Start(cfg))
	t.Cleanup(client.Stop)
	id := t.Name()
	c := &awgCascade{nodeID: id, client: client, running: true, nodePort: port, nodePub: node.PubKey(), masterPub: pub}
	cascadesMu.Lock()
	cascades[id] = c
	cascadesMu.Unlock()
	t.Cleanup(func() { cascadesMu.Lock(); delete(cascades, id); cascadesMu.Unlock() })
	st := testStoreAPI(t)
	must(st.UpsertNode(store.Node{ID: id, Host: "127.0.0.1", Enabled: true, Health: "alive"}))
	must(st.UpsertAWGCascade(store.AWGCascade{NodeID: id, Port: port, NodePub: c.nodePub, MasterPub: pub, Enabled: true}))
	return &Server{store: st}, c, stack
}

func serveCascadeDNS(t *testing.T, stack *netstack.Net, ip string, answer func(*dns.Msg) *dns.Msg) {
	t.Helper()
	addr := netip.MustParseAddrPort(ip + ":53")
	u, err := stack.ListenUDPAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	l, err := stack.ListenTCPAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dns.Msg
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			if r := answer(&q); r != nil {
				data, _ := r.Pack()
				u.WriteTo(data, peer)
			}
		}
	}()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			d := &dns.Conn{Conn: conn}
			d.SetDeadline(time.Now().Add(3 * time.Second))
			if q, err := d.ReadMsg(); err == nil {
				if r := answer(q); r != nil {
					d.WriteMsg(r)
				}
			}
			d.Close()
		}
	}()
}

func cascadeAnswer(q *dns.Msg) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET}
	if h.Rrtype == dns.TypeA {
		r.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 53)}}
	} else {
		r.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")}}
	}
	return r
}

func TestAWGDNSInsideExistingPeer(t *testing.T) {
	s, c, stack := dnsCascade(t)
	serveCascadeDNS(t, stack, "1.1.1.1", cascadeAnswer)
	before, err := c.client.LiveEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, err := s.checkAWGDNS(ctx, c.nodeID)
	if err != nil || r.Name != "example.com." || r.CheckedAt == 0 || r.System.Status != "ok" || !slices.Equal(r.System.Answers, []string{"192.0.2.53"}) || len(r.Checks) != 4 {
		t.Fatalf("report: %+v %v", r, err)
	}
	for i, v := range r.Checks {
		want := []string{"192.0.2.53", "2001:db8::1"}[i%2]
		if v.Server != "1.1.1.1" || v.Network != []string{"udp", "tcp"}[i/2] ||
			v.Type != []string{"A", "AAAA"}[i%2] || v.Status != "ok" || !slices.Equal(v.Answers, []string{want}) {
			t.Errorf("wrong reply: %+v", v)
		}
	}
	if after, err := c.client.LiveEndpoint(); err != nil || before != after || c.client.SetEndpointIP(before.Addr()) == nil {
		t.Fatal("diagnosis moved or pinned peer")
	}
	if _, err := s.checkAWGDNS(ctx, "missing"); err == nil {
		t.Fatal("missing cascade reported as DNS result")
	}
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	if _, err := s.checkAWGDNS(ctx, c.nodeID); err == nil {
		t.Fatal("overlapping path change ignored")
	}
}

func TestAWGDNSChangeAndRollback(t *testing.T) {
	s, c, stack := dnsCascade(t)
	for key, value := range map[string]string{"dns_domestic": "77.88.8.8", "dns_remote": "https://resolver.invalid/dns-query"} {
		if err := s.store.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if s.store.GetSetting(key, "") != value {
				t.Error("subscription DNS changed", key)
			}
		}()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var defaults, primary, spare atomic.Int32
	var silent atomic.Bool
	serveCascadeDNS(t, stack, "1.1.1.1", func(q *dns.Msg) *dns.Msg { defaults.Add(1); return cascadeAnswer(q) })
	serveCascadeDNS(t, stack, "192.0.2.53", func(q *dns.Msg) *dns.Msg {
		primary.Add(1)
		if silent.Load() {
			return nil
		}
		return cascadeAnswer(q)
	})
	serveCascadeDNS(t, stack, "192.0.2.54", func(q *dns.Msg) *dns.Msg { spare.Add(1); return cascadeAnswer(q) })
	current := func(want ...string) {
		t.Helper()
		got, err := s.currentAWGDNS(c.nodeID)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("current: %v %v want %v", got, err, want)
		}
		got[0] = "invalid"
	}
	current("1.1.1.1")
	for _, bad := range [][]string{{"https://example.com/SECRET"}, {"192.0.2.53", "::1"}, {"127.0.0.1"}, {"100.100.100.200"}, {"0.0.0.0"}, {"169.254.169.254"}, {"192.0.2.53:53"}, {"192.0.2.53", "192.0.2.53"}, {"224.0.0.1"}, {"2001:db8::1"}} {
		if err := s.applyAWGDNS(ctx, c.nodeID, bad); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Fatal("unsafe input accepted or reflected")
		}
	}
	servers := []string{"192.0.2.53", "192.0.2.54"}
	done := s.reserveSurvey(c.nodeID)
	if done == nil {
		t.Fatal("can't reserve")
	}
	err := s.applyAWGDNS(ctx, c.nodeID, servers)
	done()
	if err == nil {
		t.Fatal("concurrent change accepted")
	}
	if primary.Load()+defaults.Load()+spare.Load() != 0 {
		t.Fatal("preflight dialed despite invalid or busy request")
	}
	commits := 0
	if err := s.applyAWGDNSWithCommit(ctx, c.nodeID, []string{"1.1.1.1"}, servers, func() error { commits++; return errors.New("SECRET") }); err == nil || commits != 1 || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("failed commit: %v count %d", err, commits)
	}
	current("1.1.1.1")
	if _, err := c.lookupAWG(ctx, "sample.invalid"); err != nil || defaults.Load() != 1 {
		t.Fatal("previous resolver not restored", err)
	}
	if err := s.applyAWGDNS(ctx, c.nodeID, servers); err != nil {
		t.Fatal(err)
	}
	servers[0] = "invalid"
	current("192.0.2.53", "192.0.2.54")
	if err := s.applyAWGDNSWithCommit(ctx, c.nodeID, []string{"1.1.1.1"}, nil, func() error { commits++; return nil }); err == nil || commits != 1 {
		t.Fatal("stale preview accepted")
	}
	r, err := s.checkAWGDNS(ctx, c.nodeID)
	if err != nil || len(r.Checks) != 8 || r.System.Status != "ok" || r.Checks[0].Server != "192.0.2.53" || r.Checks[4].Server != "192.0.2.54" {
		t.Fatal(r, err)
	}
	// sample.invalid is not a host name the master can resolve. A second
	// DNS exchange over the resulting TCP stream proves the data path too.
	raw, err := c.dialAWG(ctx, "tcp", "sample.invalid:53", false)
	if err != nil {
		t.Fatal(err)
	}
	tcp := &dns.Conn{Conn: raw}
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	reply, _, err := (&dns.Client{Net: "tcp"}).ExchangeWithConnContext(ctx, q, tcp)
	tcp.Close()
	if err != nil || len(reply.Answer) != 1 || defaults.Load() != 1 {
		t.Fatal("wrong TCP path", err)
	}
	silent.Store(true)
	p, b := primary.Load(), spare.Load()
	start := time.Now()
	conn, err := c.dialAWG(ctx, "udp", "sample.invalid:1234", false)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if primary.Load() != p+1 || spare.Load() != b+1 || defaults.Load() != 1 || time.Since(start) > 5*time.Second {
		t.Fatal("wrong fallback")
	}
	t.Logf("first DNS silent; tunnel fallback in %d ms", time.Since(start).Milliseconds())
	if err := s.applyAWGDNS(ctx, c.nodeID, []string{"192.0.2.53"}); err == nil {
		t.Fatal("unresponsive candidate accepted")
	}
	current("192.0.2.53", "192.0.2.54")
	if err := s.applyAWGDNS(ctx, c.nodeID, nil); err != nil {
		t.Fatal(err)
	}
	current("1.1.1.1")
}

func TestAWGDNSRejectsStalePeer(t *testing.T) {
	s, c, stack := dnsCascade(t)
	var calls atomic.Int32
	serveCascadeDNS(t, stack, "192.0.2.53", func(q *dns.Msg) *dns.Msg { calls.Add(1); return cascadeAnswer(q) })
	if _, err := s.store.DB().Exec(`UPDATE awg_cascades SET node_pub='changed' WHERE node_id=?`, c.nodeID); err != nil {
		t.Fatal(err)
	}
	if err := s.applyAWGDNS(t.Context(), c.nodeID, []string{"192.0.2.53"}); err == nil || calls.Load() != 0 {
		t.Fatal("wrong live identity reached DNS", err)
	}
}

func TestAWGDNSPreviewAndRecheck(t *testing.T) {
	s, c, stack := dnsCascade(t)
	var calls atomic.Int32
	serveCascadeDNS(t, stack, "192.0.2.53", func(q *dns.Msg) *dns.Msg {
		if calls.Add(1) == 3 {
			return new(dns.Msg).SetRcode(q, dns.RcodeNameError)
		}
		return cascadeAnswer(q)
	})
	ctx := t.Context()
	candidate := []string{"192.0.2.53"}
	previous, err := s.previewAWGDNS(ctx, c.nodeID, candidate)
	if err != nil || calls.Load() != 1 || !slices.Equal(previous, []string{"1.1.1.1"}) {
		t.Fatal("preview", previous, err)
	}
	commits := 0
	commit := func() error { commits++; return nil }
	if err := s.applyAWGDNSWithCommit(ctx, c.nodeID, previous, candidate, commit); err == nil || commits != 0 {
		t.Fatal("post-check failure was committed")
	}
	if got, err := s.currentAWGDNS(c.nodeID); err != nil || !slices.Equal(got, previous) {
		t.Fatal("resolver not rolled back", got, err)
	}
	if err := s.applyAWGDNSWithCommit(ctx, c.nodeID, previous, candidate, commit); err != nil || commits != 1 {
		t.Fatal("commit", err)
	}
	if got, err := s.currentAWGDNS(c.nodeID); err != nil || !slices.Equal(got, candidate) {
		t.Fatal("resolver not committed", got, err)
	}
}

func TestAWGDNSRejectsSinkhole(t *testing.T) {
	s, c, stack := dnsCascade(t)
	serveCascadeDNS(t, stack, "192.0.2.53", func(q *dns.Msg) *dns.Msg {
		r := cascadeAnswer(q)
		if a, ok := r.Answer[0].(*dns.A); ok {
			a.A = net.IPv4zero
		}
		return r
	})
	if err := s.applyAWGDNS(t.Context(), c.nodeID, []string{"192.0.2.53"}); err == nil {
		t.Fatal("example.com sinkhole accepted as proof")
	}
}

func TestAWGDNSCancelAfterSwap(t *testing.T) {
	s, c, stack := dnsCascade(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	serveCascadeDNS(t, stack, "192.0.2.53", func(q *dns.Msg) *dns.Msg {
		if calls.Add(1) == 2 {
			cancel()
			return nil
		}
		return cascadeAnswer(q)
	})
	if err := s.applyAWGDNS(ctx, c.nodeID, []string{"192.0.2.53"}); err == nil || ctx.Err() == nil {
		t.Fatal("ignored cancellation")
	}
	if got, err := s.currentAWGDNS(c.nodeID); err != nil || !slices.Equal(got, []string{"1.1.1.1"}) {
		t.Fatal("resolver not rolled back", got, err)
	}
}
