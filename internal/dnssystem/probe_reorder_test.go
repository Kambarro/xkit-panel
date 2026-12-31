package dnssystem

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func (r *Response) verify(ctx context.Context) bool {
	return r.verifyTrial(ctx, noDomainNodes, -1)
}

func TestDNSReorderProbe(t *testing.T) {
	if os.Getenv("XKIT_DNS_REORDER_CHILD") != "yes" {
		if os.Geteuid() == 0 {
			t.Skip("requires an unprivileged user namespace")
		}
		const script = `set -eu
ip link set lo up
mount -t tmpfs none /etc
echo 'hosts: files dns' >/etc/nsswitch.conf
touch /etc/xkit-private-probe
exec "$1" -test.run '^TestDNSReorderProbe$' -test.v`
		cmd := exec.Command("unshare", "-Urmpnf", "--mount-proc", "--propagation", "private", "sh", "-c", script, "sh", os.Args[0])
		cmd.Env = []string{"XKIT_DNS_REORDER_CHILD=yes", "PATH=/usr/sbin:/usr/bin:/bin", "GOMAXPROCS=1"}
		out, err := cmd.CombinedOutput()
		if err != nil && strings.Contains(string(out), "unshare failed") {
			t.Skipf("no namespaces: %s", out)
		}
		if err != nil || !strings.Contains(string(out), "--- PASS: TestDNSReorderProbe") {
			t.Fatalf("%v: %s", err, out)
		}
		t.Log(string(out))
		return
	}
	if _, err := os.Stat("/etc/xkit-private-probe"); err != nil || os.Getpid() != 1 || os.Geteuid() != 0 {
		t.Fatal("not in disposable namespace")
	}
	var servers []string
	var fail [16]atomic.Int32
	for i := range fail {
		ip := fmt.Sprintf("192.0.2.%d", i+10)
		args := []string{"addr", "add", ip + "/32", "dev", "lo"}
		if i%2 == 1 {
			ip = fmt.Sprintf("2001:db8::%x", i+10)
			args = []string{"addr", "add", ip + "/128", "dev", "lo", "nodad"}
		}
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		servers = append(servers, ip)
		for j, network := range []string{"udp", "tcp"} {
			handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				m := new(dns.Msg).SetReply(q)
				question := q.Question[0]
				bit := 2 * j
				if question.Qtype == dns.TypeA {
					h := dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET}
					m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("198.51.100.15")}}
				} else {
					bit++ // NOERROR/NODATA for AAAA
				}
				if mask := fail[i].Load(); mask < 0 {
					return
				} else if mask&(1<<bit) != 0 {
					m.SetRcode(q, dns.RcodeServerFailure)
					m.Answer = nil
				}
				w.WriteMsg(m)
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
				out, _ := exec.Command("ip", "addr", "show").CombinedOutput()
				t.Fatalf("%v: %s", err, out)
			}
			go srv.ActivateAndServe()
			defer srv.Shutdown()
		}
	}
	t.Run("priority", func(t *testing.T) {
		defer fail[2].Store(0)
		for bit := range 4 {
			fail[2].Store(1 << bit)
			a, b, bad, d := servers[0], servers[1], servers[2], servers[3]
			for _, tc := range []struct {
				order                    []string
				reorder, allow, degraded bool
			}{
				{[]string{a, b, bad, d}, true, true, true},
				{[]string{b, a, d, bad}, true, true, true},
				{[]string{a, bad, b, d}, true, false, false},
				{[]string{bad, a, b, d}, true, false, false},
				{[]string{a, b, d, bad}, false, false, false},
				{[]string{b, a}, true, true, false},
				{[]string{b}, true, false, false},
			} {
				r := Response{Proposed: tc.order, Reorder: tc.reorder, Timeout: 1, ProbeSeconds: 3}
				if ok := r.preflight(t.Context()); ok != tc.allow || r.Degraded != tc.degraded || !ok && tc.reorder && len(tc.order) > 1 && r.Reason != "unsafe_priority" {
					t.Errorf("bit %d order %v reorder %t: ok=%t degraded=%t reason=%s", bit, tc.order, tc.reorder, ok, r.Degraded, r.Reason)
				}
				if len(r.Checks) != 4*len(tc.order) {
					t.Fatalf("missing checks: %+v", r.Checks)
				}
				for i, c := range r.Checks {
					want := "ok"
					if i%2 == 1 {
						want = "empty"
					}
					if tc.order[i/4] == bad && i%4 == bit {
						want = "SERVFAIL"
					}
					if c.Server != tc.order[i/4] || c.Status != want {
						t.Fatalf("check %d: %+v, want %s", i, c, want)
					}
				}
			}
		}
	})
	t.Run("silentSecond", func(t *testing.T) {
		fail[1].Store(-1)
		defer fail[1].Store(0)
		r := Response{Proposed: servers, Reorder: true, Timeout: 1, ProbeSeconds: 3}
		if r.preflight(t.Context()) || r.Reason != "unsafe_priority" || r.Checks[4].Status != "timeout" || r.Checks[8].Status != "ok" {
			t.Fatalf("silent second, working third: %+v", r)
		}
		order := append([]string(nil), servers...)
		order[1], order[2] = order[2], order[1]
		r = Response{Proposed: order, Reorder: true, Timeout: 1, ProbeSeconds: 3}
		if !r.preflight(t.Context()) || !r.Degraded || r.Checks[4].Status != "ok" || r.Checks[8].Status != "timeout" {
			t.Fatalf("promoted working reserve: %+v", r)
		}
	})
	t.Run("cancelTail", func(t *testing.T) {
		fail[15].Store(-1)
		defer fail[15].Store(0)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		r := Response{Proposed: servers, Reorder: true, Timeout: 1, ProbeSeconds: 3}
		if r.preflight(ctx) || r.Degraded || len(r.Checks) != 64 || r.Checks[63].Status != "incomplete" || r.Checks[0].Status != "ok" {
			t.Fatalf("incomplete tail: %+v", r)
		}
	})
	t.Run("reserve", func(t *testing.T) {
		config := "nameserver " + strings.Join(servers, "\nnameserver ") + "\noptions timeout:2 attempts:1\n"
		if err := os.WriteFile("/etc/resolv.conf", []byte(config), 0644); err != nil {
			t.Fatal(err)
		}
		r := Response{Current: servers, Proposed: servers, Reorder: true, Timeout: 2, ProbeSeconds: 2}
		if !r.preflight(t.Context()) || r.Degraded || len(r.Checks) != 64 {
			t.Fatalf("full list: %+v", r)
		}
		if !r.verify(t.Context()) || r.System.Status != "ok" || r.Reserve.Status != "ok" || r.Reserve.Server != servers[1] || r.Reserve.MS < 2000 || r.Reason != "reserve_over_budget" {
			t.Errorf("long timeout: system=%+v reserve=%+v reason=%s", r.System, r.Reserve, r.Reason)
		}
		t.Logf("reserve=%+v reason=%s", r.Reserve, r.Reason)
		strict := Response{Current: servers, Timeout: 2, ProbeSeconds: 2}
		if strict.verify(t.Context()) {
			t.Fatal("accepted replacement over budget")
		}
		fail[1].Store(15)
		defer fail[1].Store(0)
		r = Response{Current: servers, Reorder: true, Timeout: 2, ProbeSeconds: 4}
		if r.verify(t.Context()) || r.Reserve.Status != "ok" || r.Reserve.Server != servers[2] {
			t.Errorf("newly broken second, working third: %+v", r.Reserve)
		}
		fail[2].Store(15)
		defer fail[2].Store(0)
		if r.verify(t.Context()) || r.Reserve.Status == "ok" || r.Reserve.Server != "" {
			t.Fatalf("fourth counted as a reserve: %+v", r.Reserve)
		}
		one := Response{Current: servers[:1], Reorder: true, Timeout: 2, ProbeSeconds: 4}
		if one.verify(t.Context()) {
			t.Fatal("reorder without reserve")
		}
	})
}
