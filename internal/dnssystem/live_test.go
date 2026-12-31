package dnssystem

import (
	"context"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func ipv4Reply(r *dns.Msg, h dns.RR_Header, mode any) {
	if h.Rrtype == dns.TypeA {
		if mode == "empty A" {
			r.Answer = nil
		}
		return
	}
	r.Answer = nil
	switch mode {
	case "wrong name":
		h.Name = "other.example."
		r.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")}}
	case "wrong type":
		h.Rrtype = dns.TypeA
		r.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("192.0.2.123")}}
	case "wrong question":
		r.Question[0].Qtype = dns.TypeA
	case "nxdomain":
		r.Rcode = dns.RcodeNameError
	case "referral":
		h.Rrtype = dns.TypeNS
		r.Ns = []dns.RR{&dns.NS{Hdr: h, Ns: "ns.example.com."}}
	case "soa":
		h.Rrtype = dns.TypeSOA
		r.Ns = []dns.RR{&dns.SOA{Hdr: h, Ns: "ns.example.com.", Mbox: "admin.example.com."}}
	}
}

func noDomainNodes(context.Context, int) (int, int, error) { return 0, 0, nil }

func live(t *testing.T, script string) {
	t.Helper()
	var udp *dns.Server
	var silent atomic.Bool
	var mode atomic.Value
	servers := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
	for _, ip := range servers {
		for _, network := range []string{"udp", "tcp"} {
			handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				if len(q.Question) != 1 || q.Question[0].Name != "example.com." {
					return
				}
				r := new(dns.Msg).SetReply(q)
				if ip == servers[1] && silent.Load() {
					return
				}
				h := dns.RR_Header{Name: "example.com.", Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: 1}
				if h.Rrtype == dns.TypeA {
					r.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("192.0.2.123")}}
				} else {
					r.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")}}
				}
				if ip == servers[0] {
					ipv4Reply(r, h, mode.Load())
				}
				w.WriteMsg(r)
			})
			addr := net.JoinHostPort(ip, "53")
			srv := &dns.Server{Handler: handler, Net: network}
			var err error
			if network == "udp" {
				srv.PacketConn, err = net.ListenPacket(network, addr)
			} else {
				srv.Listener, err = net.Listen(network, addr)
			}
			if err != nil {
				t.Fatal(err)
			}
			go srv.ActivateAndServe()
			defer srv.Shutdown()
			if ip == "192.0.2.3" && network == "udp" {
				udp = srv
			}
		}
	}
	check := Response{Proposed: servers[:1], Timeout: 1, ProbeSeconds: 5}
	for _, good := range []string{"IPv4 only", "soa"} {
		mode.Store(good)
		if !check.preflight(t.Context()) || check.Checks[1].Status != "empty" || check.Checks[3].Status != "empty" {
			t.Fatalf("%s with NOERROR/NODATA for AAAA: %+v", good, check.Checks)
		}
	}
	for _, bad := range []string{"wrong name", "wrong type", "wrong question", "nxdomain", "referral", "empty A"} {
		mode.Store(bad)
		if check.preflight(t.Context()) {
			t.Fatalf("accepted %s: %+v", bad, check.Checks)
		}
	}
	mode.Store("IPv4 only")
	// Prime the Go resolver in the private namespace before the first apply.
	const path = "/etc/resolv.conf"
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("nameserver "+strings.Join(servers, "\nnameserver ")+"\noptions timeout:1 attempts:2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	silent.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	timer := time.AfterFunc(100*time.Millisecond, cancel)
	gotProbe := probe(ctx, servers[1], "udp", dns.TypeAAAA)
	timer.Stop()
	cancel()
	if gotProbe.Status != "incomplete" || gotProbe.MS >= 1000 {
		t.Fatalf("cancelled while awaiting AAAA: %+v", gotProbe)
	}
	if got := lookup(ctx, servers); got.Status != "incomplete" || got.Server != "" {
		t.Fatalf("cancelled reserve lookup: %+v", got)
	}
	if got := probe(t.Context(), servers[1], "udp", dns.TypeAAAA); got.Status != "timeout" {
		t.Fatalf("silent AAAA: %+v", got)
	}
	r := Response{Current: servers, Timeout: 1, ProbeSeconds: 5}
	r.measureReserve(t.Context())
	if r.Reserve.Status != "ok" || r.Reserve.Server != servers[2] || r.Reserve.MS < 1900 {
		t.Fatalf("silent first backup: %+v", r.Reserve)
	}
	t.Logf("second backup: %+v", r.Reserve)
	silent.Store(false)
	if got := lookup(t.Context(), servers); got.Status != "ok" || got.Server != servers[1] {
		t.Fatalf("working first backup: %+v", got)
	}
	if got := lookup(t.Context(), []string{servers[0], servers[2], servers[1]}); got.Status != "error" || got.Server != "" {
		t.Fatalf("accepted unexpected resolver order: %+v", got)
	}
	if err := os.WriteFile(path, before, 0644); err != nil {
		t.Fatal(err)
	}
	do := func(session, action, token string, ips ...string) Response {
		t.Helper()
		return execute(t.Context(), script, session, 5, Request{Action: action, Servers: ips, Token: token, Confirm: token != ""}, noDomainNodes)
	}
	candidates := []string{"192.0.2.2", "192.0.2.3"}
	p := do("alice", "preview", "", candidates...)
	if p.Token == "" || len(p.Checks) != 8 {
		t.Fatalf("preview: %+v", p)
	}
	if got := do("other", "apply", p.Token, candidates...); got.State == "pending" {
		t.Fatal("wrong session")
	}
	if got := do("alice", "apply", p.Token, "192.0.2.3", "192.0.2.2"); got.State == "pending" {
		t.Fatal("wrong order")
	}
	got := do("alice", "apply", p.Token, candidates...)
	if got.State != "pending" || got.Token == "" || got.Token == p.Token || got.Reserve == nil || got.Reserve.Status != "ok" || got.Reserve.MS < 950 || got.System == nil || got.System.Status != "ok" {
		t.Fatalf("apply: %+v", got)
	}
	t.Logf("system=%dms simulated-primary-timeout=%dms budget=%ds", got.System.MS, got.Reserve.MS, got.ProbeSeconds)
	if stale := do("alice", "confirm", strings.Repeat("a", 64)); stale.State == "confirmed" {
		t.Fatal("stale vote")
	}
	if status := do("alice", "status", ""); status.Token != "" || status.State != "pending" {
		t.Fatalf("status: %+v", status)
	}
	if rollback := do("alice", "rollback", got.Token); rollback.State != "rolled_back" {
		t.Fatalf("rollback: %+v", rollback)
	}
	time.Sleep(250 * time.Millisecond)
	p = do("alice", "preview", "", candidates...)
	oldVote := got.Token
	got = do("alice", "apply", p.Token, candidates...)
	if got.State != "pending" {
		t.Fatalf("second pending: %+v", got)
	}
	if stale := do("alice", "confirm", oldVote); stale.State == "confirmed" {
		t.Fatal("wrong vote")
	}
	if v := do("alice", "confirm", got.Token); v.State != "confirmed" {
		t.Fatalf("confirm: %+v", v)
	}
	time.Sleep(250 * time.Millisecond)
	restore := Request{Action: "preview", Restore: "original"}
	rp := execute(t.Context(), script, "alice", 5, restore, noDomainNodes)
	if rp.Timeout != 5 || rp.Token == "" {
		t.Fatalf("restore preview: %+v", rp)
	}
	restore.Action = "apply"
	restore.Token = rp.Token
	restore.Confirm = true
	rv := execute(t.Context(), script, "alice", 5, restore, noDomainNodes)
	if rv.State != "pending" || rv.Reserve == nil || rv.Reserve.Status != "ok" || rv.Reserve.MS < 4900 || rv.Reason != "reserve_over_budget" {
		t.Fatalf("restore vote: %+v", rv)
	}
	if v := do("alice", "confirm", rv.Token); v.State != "confirmed" {
		t.Fatalf("confirm restore: %+v", v)
	}
	time.Sleep(250 * time.Millisecond)
	udp.Shutdown()
	if blocked := do("alice", "preview", "", candidates...); blocked.Token != "" || blocked.Reason != "probe_failed" {
		t.Fatalf("accepted dead backup %+v", blocked)
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err != nil || string(b) != "nameserver 192.0.2.1\nnameserver 192.0.2.2\n" {
		t.Fatalf("rollback: %s %v", b, err)
	}
}
