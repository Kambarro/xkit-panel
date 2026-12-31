package dnssystem

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

func TestDNSTrialContext(t *testing.T) {
	var boot unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		t.Fatal(err)
	}
	for _, until := range []int64{0, boot.Nano()} {
		trial, cancel := trialContext(t.Context(), until)
		if trial.Err() != context.DeadlineExceeded {
			t.Errorf("missing or expired trial accepted: %d", until)
		}
		cancel()
	}
	parent, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	trial, cancel := trialContext(parent, boot.Nano()+int64(30*time.Second))
	defer cancel()
	want, _ := parent.Deadline()
	if got, ok := trial.Deadline(); !ok || !got.Equal(want) || trial.Err() != nil {
		t.Fatal("trial ignored shorter parent deadline")
	}
	stop()
	if trial.Err() != context.Canceled {
		t.Fatal("trial ignored cancellation")
	}
}

// Executed only by the isolated child of TestDNSNamespace. TCP works on
// every address, but the original leading pair silently drops UDP.
func liveReorder(t *testing.T, script string) {
	const path = "/etc/resolv.conf"
	before := []string{"192.0.2.1", "192.0.2.2", "2001:db8::11", "2001:db8::12"}
	after := []string{before[2], before[3], before[0], before[1]}
	file := func(ips []string) string { return "nameserver " + strings.Join(ips, "\nnameserver ") + "\n" }
	if err := os.WriteFile(path, []byte(file(before)), 0644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var lastA atomic.Int64
	for i, ip := range before {
		for _, proto := range []string{"tcp", "udp"} {
			ready := make(chan struct{})
			srv := &dns.Server{Addr: net.JoinHostPort(ip, "53"), Net: proto, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				if i < 2 && proto == "udp" {
					return
				}
				if len(q.Question) != 1 || q.Question[0].Name != name {
					t.Error("unexpected DNS question")
					return
				}
				m := new(dns.Msg).SetReply(q)
				// Without RA an empty AAAA response is a lame referral to Go.
				m.RecursionAvailable = true
				if q.Question[0].Qtype == dns.TypeA {
					if i == 2 && proto == "udp" {
						lastA.Store(time.Since(start).Milliseconds())
					}
					m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 2}, A: net.ParseIP("192.0.2.100")}}
				}
				_ = w.WriteMsg(m)
			})}
			done := make(chan error, 1)
			go func() { done <- srv.ListenAndServe() }()
			select {
			case <-ready:
			case err := <-done:
				t.Fatal(err)
			}
			t.Cleanup(func() {
				srv.Shutdown()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
		}
	}
	checks := 0
	failAfter := false
	nodes := func(ctx context.Context, budget int) (int, int, error) {
		checks++
		if budget != 5 || ctx.Err() != nil {
			t.Fatal("bad node budget")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) == file(before) {
			return 2, 0, nil
		}
		if string(b) != file(after) {
			t.Fatalf("unexpected state during probe: %s", b)
		}
		if failAfter {
			return 2, 1, nil
		}
		return 2, 2, nil
	}
	run := func(req Request) Response { return execute(t.Context(), script, "fixture", 5, req, nodes) }
	disk := func(want string) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil || string(b) != want {
			t.Fatalf("unexpected DNS file %q %v", b, err)
		}
	}
	preview := Request{Action: "preview", Reorder: true, Servers: after}
	plan := run(preview)
	if plan.State != "preview" || plan.Token == "" || !plan.Reorder || !plan.Degraded || plan.Reason != "reserve_over_budget" || plan.Timeout != 5 || !slices.Equal(plan.Current, before) || !slices.Equal(plan.Proposed, after) || len(plan.Checks) != 16 {
		t.Fatalf("reorder preview: state=%s reason=%s current=%v", plan.State, plan.Reason, plan.Current)
	}
	disk(file(before))
	if p := run(Request{Action: "preview", Reorder: true, Servers: []string{before[1], before[2], before[3], before[0]}}); p.Token != "" {
		t.Fatal("accepted TCP-only primary")
	}
	apply := Request{Action: "apply", Servers: after, Reorder: true, Confirm: true, Token: plan.Token}
	failAfter = true
	refused := run(apply)
	if refused.State != "rolled_back" || refused.Reason != "nodes_unverified" || checks != 2 {
		t.Fatalf("failed node after trial: %s %s checks=%d system=%+v reserve=%+v", refused.State, refused.Reason, checks, refused.System, refused.Reserve)
	}
	disk(file(before))
	time.Sleep(250 * time.Millisecond)
	failAfter = false
	apply.Token = run(preview).Token
	pending := run(apply)
	if pending.State != "pending" || !pending.Reorder || !pending.Degraded || pending.Token == "" || pending.Reserve == nil || pending.Reserve.Server != after[1] || pending.Reserve.MS < 4900 || pending.Reason != "reserve_over_budget" {
		t.Fatalf("trial: %s %s reserve=%+v", pending.State, pending.Reason, pending.Reserve)
	}
	disk(file(after))
	confirmed := run(Request{Action: "confirm", Confirm: true, Token: pending.Token})
	if checks != 5 || pending.NodesChecked != 2 || confirmed.NodesChecked != 2 || confirmed.State != "confirmed" || !confirmed.Reorder || !confirmed.Degraded {
		t.Fatalf("confirmation: %s %s", confirmed.State, confirmed.Reason)
	}
	time.Sleep(250 * time.Millisecond)
	disk(file(after))
	if got := run(Request{Action: "status"}); got.Changed || got.State != "confirmed" {
		t.Fatal("incorrect saved status")
	}
	if err := os.WriteFile(path, []byte(file(before)), 0644); err != nil {
		t.Fatal(err)
	}
	if status := savedStatus(t.Context(), script); !status.Changed {
		t.Fatal("restart check missed changed file")
	}
	if got := run(Request{Action: "status"}); !got.Changed || got.Writable || got.Reason != "external_change" {
		t.Fatalf("missed drift: %s %s", got.State, got.Reason)
	}
	disk(file(before))
	t.Run("timeout30", func(t *testing.T) {
		// A separate static file and journal inside the disposable namespace.
		if err := os.Rename("/etc/xkit-dns", "/etc/previous-dns"); err != nil {
			t.Fatal(err)
		}
		const options = "options timeout:30 attempts:1\n"
		pair := []string{before[3], before[2]}
		if err := os.WriteFile(path, []byte(file(before[2:])+options), 0644); err != nil {
			t.Fatal(err)
		}
		disk := func(want string) {
			t.Helper()
			if b, err := os.ReadFile(path); err != nil || string(b) != want {
				t.Errorf("unexpected trial file %q %v", b, err)
			}
		}
		calls := 0
		routes := func(ctx context.Context, budget int) (int, int, error) {
			calls++
			deadline, ok := ctx.Deadline()
			if budget != 30 || !ok || time.Until(deadline) < 30*time.Second {
				t.Errorf("short route budget: %d, remaining %v", budget, time.Until(deadline))
			}
			if calls > 1 {
				disk(file(pair) + options)
				// Serial checks would take >90s: 5.1 + 2*(30 + 13).
				select {
				case <-time.After(13 * time.Second):
				case <-ctx.Done():
					return 1, 0, ctx.Err()
				}
			}
			return 1, 1, nil
		}
		// Both votes pause before snapshot: ~35s remain for confirmation, not ~25s.
		const vote = "        if action != 'rollback':\n"
		slow := strings.Replace(script, vote, vote+"            if action == 'vote': time.sleep(10)\n", 1)
		if slow == script {
			t.Fatal("missing vote delay")
		}
		do := func(req Request) Response { return execute(t.Context(), slow, "fixture", 30, req, routes) }
		req := Request{Action: "preview", Reorder: true, Servers: pair}
		plan := do(req)
		if plan.State != "preview" || plan.Timeout != 30 || plan.Token == "" {
			t.Fatalf("preview: %s %s", plan.State, plan.Reason)
		}
		req.Action, req.Token, req.Confirm = "apply", plan.Token, true
		trial := time.Now()
		for _, want := range []string{"pending", "confirmed"} {
			phase := time.Since(start).Milliseconds()
			r := do(req)
			arrival := lastA.Load() - phase
			t.Logf("%s: %s, UDP A on second at +%dms, reserve=%+v, elapsed=%v", req.Action, r.State, arrival, r.Reserve, time.Since(trial))
			if r.State != want || r.Reason != "reserve_over_budget" || r.NodesChecked != 1 || r.Reserve == nil || r.Reserve.Status != "ok" || r.Reserve.Server != pair[1] || r.Reserve.MS < 30000 || arrival < 30000 {
				t.Fatalf("%s: %s %s, routes=%d", req.Action, r.State, r.Reason, calls)
			}
			if want == "pending" {
				body, err := json.Marshal(r)
				if err != nil || strings.Contains(string(body), "until_ns") || r.Remaining <= 0 || r.Remaining > 45 {
					t.Fatalf("unexpected public trial timing: remaining=%d err=%v", r.Remaining, err)
				}
			}
			disk(file(pair) + options)
			req = Request{Action: "confirm", Confirm: true, Token: r.Token}
		}
		if calls != 3 || time.Since(trial) >= 90*time.Second {
			t.Fatalf("trial: routes=%d elapsed=%v", calls, time.Since(trial))
		}
	})
}
