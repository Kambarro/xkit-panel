package systemapi

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A diagnostic deadline is not evidence that the remote resolver was silent.
func TestServerDNSExpiredParent(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if r := CheckServerDNS(ctx).System; r.Status != "incomplete" {
		t.Errorf("system: expired before lookup, got %q at %d ms", r.Status, r.MS)
	}
	for _, network := range []string{"udp", "tcp"} {
		r := directDNS(ctx, "127.0.0.2", network, dns.TypeA)
		if r.Status != "incomplete" {
			t.Errorf("%s: expired before sending, got %q at %d ms", network, r.Status, r.MS)
		}
	}
}

func TestServerDNSCancelledParent(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report := CheckServerDNS(ctx)
	for _, r := range append(report.Checks, report.System) {
		if r.Status != "incomplete" {
			t.Errorf("cancelled before lookup: %+v", r)
		}
	}
}

func TestServerDNSSilentUDP(t *testing.T) {
	if os.Getenv("XKIT_DNS_NETNS") != "yes" {
		t.Skip("requires port 53 in a private network namespace")
	}
	conn, err := net.ListenPacket("udp", "127.0.0.2:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	receive := func() {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, _, err := conn.ReadFrom(make([]byte, 512)); err != nil {
			t.Fatal("no query received:", err)
		}
	}
	for _, tc := range []struct {
		budget time.Duration
		want   string
	}{{100 * time.Millisecond, "incomplete"}, {4 * time.Second, "timeout"}} {
		ctx, cancel := context.WithTimeout(t.Context(), tc.budget)
		r := directDNS(ctx, "127.0.0.2", "udp", dns.TypeA)
		cancel()
		receive()
		if r.Status != tc.want {
			t.Errorf("parent %v: got %q at %d ms, want %q", tc.budget, r.Status, r.MS, tc.want)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan DNSResult, 1)
	go func() { done <- directDNS(ctx, "127.0.0.2", "udp", dns.TypeA) }()
	receive()
	cancel()
	select {
	case r := <-done:
		if r.Status != "incomplete" {
			t.Errorf("cancelled while awaiting reply: %+v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt the read")
	}
}
