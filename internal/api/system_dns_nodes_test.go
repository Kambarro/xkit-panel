package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/miekg/dns"
)

func TestSystemDNSNodes(t *testing.T) {
	if os.Getenv("XKIT_DNS_NODES_CHILD") != "yes" {
		if os.Geteuid() == 0 {
			t.Skip("requires an unprivileged user namespace")
		}
		script := `set -eu
ip link set lo up
mount -t tmpfs none /etc
mount -t tmpfs none /run
printf 'hosts: files dns\n' >/etc/nsswitch.conf
printf 'nameserver 127.0.0.9\nsearch fallback.test\noptions attempts:1 timeout:3\n' >/etc/resolv.conf
touch /run/xkit-dns-nodes
exec "$1" -test.run '^TestSystemDNSNodes$' -test.v`
		cmd := exec.CommandContext(t.Context(), "unshare", "-Urmpnf", "--mount-proc", "--propagation", "private", "sh", "-c", script, "sh", os.Args[0])
		cmd.Env = []string{"XKIT_DNS_NODES_CHILD=yes", "GOMAXPROCS=1", "GODEBUG=netdns=go", "TMPDIR=/run", "PATH=/usr/sbin:/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil && strings.Contains(string(out), "unshare failed") {
			t.Skipf("no namespaces: %s", out)
		}
		if err != nil || !strings.Contains(string(out), "--- PASS: TestSystemDNSNodes") {
			t.Fatalf("%v: %s", err, out)
		}
		t.Log(string(out))
		return
	}
	if _, err := os.Stat("/run/xkit-dns-nodes"); os.Getpid() != 1 || os.Geteuid() != 0 || err != nil {
		t.Fatal("not in disposable namespace")
	}
	var offline, silent atomic.Bool
	var queries, checks atomic.Int32
	dropped := make(chan struct{}, 2)
	pc, err := net.ListenPacket("udp4", "127.0.0.9:53")
	if err != nil {
		t.Fatal(err)
	}
	resolver := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) != 1 || q.Question[0].Name != "route.test." {
			t.Error("unexpected DNS query", q.Question)
			return
		}
		queries.Add(1)
		if silent.Load() {
			select {
			case dropped <- struct{}{}:
			default:
			}
			return
		}
		r := cascadeAnswer(q)
		if offline.Load() {
			r = new(dns.Msg).SetRcode(q, dns.RcodeNameError)
		}
		_ = w.WriteMsg(r)
	})}
	go resolver.ActivateAndServe()
	defer resolver.Shutdown()
	s := &Server{store: testStoreAPI(t)}
	for _, n := range []store.Node{
		{ID: "a", Host: "route.test", Tunnel: "hysteria2", Port: 8443, TunnelCfg: `{"id":"fixture"}`, Health: "alive", Enabled: true},
		{ID: "b", Host: "off.test"}, {ID: "c", Host: "setup.test", Health: "provisioning", Enabled: true},
		{ID: "d", Host: "2001:db8::10", Enabled: true}, {ID: "e", Host: "192.0.2.10", Enabled: true},
	} {
		if e := s.store.UpsertNode(n); e != nil {
			t.Fatal(e)
		}
	}
	fail := false
	s.cascadeChecks = &cascadeChecks{
		snapshot: func(context.Context) ([]byte, error) {
			return []byte(`{"outbounds":[{"tag":"a","protocol":"hysteria","settings":{"address":"endpoint.test","port":8443,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"sni.test"}}}]}`), nil
		},
		matches: func(_ context.Context, id string, _ map[string]any, dynamic bool) (bool, error) {
			return id == "a" && !dynamic, nil
		},
		check: func(_ context.Context, ob map[string]any, port int, _ nodesapi.CascadeAttempt, fresh bool) (time.Duration, error) {
			if !fresh || port != 8443 || ob["settings"].(map[string]any)["address"] != "endpoint.test" {
				t.Error("reused transport or changed endpoint")
			}
			checks.Add(1)
			if fail {
				return 0, errors.New("offline")
			}
			return time.Millisecond, nil
		},
	}
	check := func(t *testing.T, want int) {
		t.Helper()
		before := queries.Load()
		total, passed, err := s.checkSystemDNSNodes(t.Context(), 2)
		if err != nil || total != 1 || passed != want || queries.Load() == before {
			t.Fatalf("total=%d passed=%d err=%v queries=%d", total, passed, err, queries.Load())
		}
	}
	check(t, 1)
	offline.Store(true)
	check(t, 0)
	offline.Store(false)
	fail = true
	check(t, 0)
	if checks.Load() < 2 || s.getNode("a").Health != "alive" {
		t.Fatal("missing fresh probe or changed health")
	}
	fail = false
	t.Run("fresh", func(t *testing.T) {
		// A lookup started before the DNS change must not supply this result.
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		done := make(chan struct{})
		defer func() { cancel(); <-done }()
		silent.Store(true)
		go func() { defer close(done); _, _ = net.DefaultResolver.LookupNetIP(ctx, "ip", "route.test.") }()
		for range 2 {
			select {
			case <-dropped:
			case <-ctx.Done():
				t.Fatal("missing old DNS request")
			}
		}
		silent.Store(false)
		check(t, 1)
	})
	t.Run("deadlines", func(t *testing.T) {
		silent.Store(true)
		defer silent.Store(false)
		start := time.Now()
		total, passed, err := s.checkSystemDNSNodes(t.Context(), 1)
		if err != nil || passed != 0 || total != 1 || time.Since(start) > 2*time.Second {
			t.Fatal("per-node timeout", total, passed, err)
		}
		ctx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		if _, _, err = s.checkSystemDNSNodes(ctx, 2); err == nil {
			t.Fatal("cancelled inventory accepted")
		}
	})
	t.Run("changed", func(t *testing.T) {
		previous := s.cascadeChecks.check
		defer func() { s.cascadeChecks.check = previous }()
		s.cascadeChecks.check = func(context.Context, map[string]any, int, nodesapi.CascadeAttempt, bool) (time.Duration, error) {
			_, err := s.store.DB().Exec(`UPDATE nodes SET tunnel_cfg='{"id":"changed"}' WHERE id='a'`)
			return time.Millisecond, err
		}
		if _, _, err := s.checkSystemDNSNodes(t.Context(), 2); err == nil || strings.Contains(err.Error(), "changed") {
			t.Fatal("accepted replacement or leaked configuration", err)
		}
	})
	t.Run("dynamic", func(t *testing.T) {
		if err := s.store.SetSetting(pathKey("a"), `{"Mode":"auto","Active":"ipv6","Host":"route.test","Port":8443,"Transport":"hysteria2"}`); err != nil {
			t.Fatal(err)
		}
		slot := s.pathSlot("a")
		slot.active, slot.endpoint = "ipv6", "2001:db8::1"
		slot.nextTarget = 1
		slot.dns.entries = map[string]dnsPathEntry{"ipv6": {IP: slot.endpoint, until: time.Now().Add(time.Minute)}}
		before := slot.dns.entries["ipv6"]
		raw, _ := s.cascadeChecks.snapshot(t.Context())
		ob, err := pathOutbound(raw, "a", slot.endpoint, 1280)
		if err != nil {
			t.Fatal(err)
		}
		slot.installed = ob
		s.cascadeChecks.matches = func(_ context.Context, id string, _ map[string]any, dynamic bool) (bool, error) {
			return dynamic && id == "a", nil
		}
		s.cascadeChecks.check = func(_ context.Context, ob map[string]any, _ int, _ nodesapi.CascadeAttempt, fresh bool) (time.Duration, error) {
			if !fresh || ob["settings"].(map[string]any)["address"] != slot.endpoint {
				t.Error("not the active path")
			}
			return time.Millisecond, nil
		}
		check(t, 1)
		if slot.nextTarget != 1 || slot.dns.entries["ipv6"] != before || slot.endpoint != before.IP {
			t.Fatal("mutated path or lease")
		}
	})
	t.Run("mixed", func(t *testing.T) {
		b := &Server{store: testStoreAPI(t)}
		var live atomic.Int32
		b.cascadeChecks = &cascadeChecks{snapshot: s.cascadeChecks.snapshot,
			matches: func(_ context.Context, id string, _ map[string]any, dynamic bool) (bool, error) { return dynamic, nil },
			check: func(ctx context.Context, ob map[string]any, _ int, _ nodesapi.CascadeAttempt, _ bool) (time.Duration, error) {
				if live.Add(1) > 2 {
					t.Error("unbounded parallelism")
				}
				defer live.Add(-1)
				time.Sleep(10 * time.Millisecond)
				if ob["tag"] == "bad" {
					return 0, errors.New("offline")
				}
				return time.Millisecond, nil
			},
		}
		raw, _ := b.cascadeChecks.snapshot(t.Context())
		for _, id := range []string{"bad", "good", "down"} {
			if err := b.store.UpsertNode(store.Node{ID: id, Host: "route.test", Enabled: true, Tunnel: "hysteria2", Port: 8443, TunnelCfg: `{}`, Health: "down"}); err != nil {
				t.Fatal(err)
			}
			if err := b.store.SetSetting(pathKey(id), `{"Mode":"ipv4","Active":"ipv4","Host":"route.test","Port":8443,"Transport":"hysteria2"}`); err != nil {
				t.Fatal(err)
			}
			slot := b.pathSlot(id)
			slot.active, slot.endpoint = "ipv4", "192.0.2.53"
			ob, err := pathOutbound(raw, "a", slot.endpoint, 1280)
			if err != nil {
				t.Fatal(err)
			}
			ob["tag"] = id
			slot.installed = ob
		}
		if total, passed, err := b.checkSystemDNSNodes(t.Context(), 2); err != nil || total != 3 || passed != 2 {
			t.Fatal(total, passed, err)
		}
	})
	t.Run("SOCKS", systemDNSNodeSOCKS)
	t.Run("inventory", systemDNSNodesInventory)
}

func systemDNSNodeSOCKS(t *testing.T) {
	s, c, stack := dnsCascade(t)
	if err := s.store.UpsertNode(store.Node{ID: c.nodeID, Host: "route.test", Enabled: true, Tunnel: "ws", Port: 8443, TunnelCfg: `{}`}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c.socksLn, c.socksPort = ln, ln.Addr().(*net.TCPAddr).Port
	go c.socksServe()
	target, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort("192.0.2.53:8443"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		if conn, err := target.Accept(); err == nil {
			defer conn.Close()
			_, _ = conn.Write([]byte("ok"))
		}
	}()
	s.cascadeChecks = &cascadeChecks{
		snapshot: func(context.Context) ([]byte, error) { return nil, errors.New("unexpected fallback") },
		matches: func(_ context.Context, id string, ob map[string]any, dynamic bool) (bool, error) {
			return !dynamic && id == c.nodeID && ob["settings"].(map[string]any)["port"] == c.socksPort, nil
		},
		https: func(ctx context.Context, _ nodesapi.CascadeAttempt, dial func(context.Context, string) (net.Conn, error)) (time.Duration, error) {
			conn, err := dial(ctx, "192.0.2.53:8443")
			if err != nil {
				return 0, err
			}
			defer conn.Close()
			until, _ := ctx.Deadline()
			conn.SetDeadline(until)
			var buf [2]byte
			if _, err := io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "ok" {
				return 0, errors.New("no reply")
			}
			return time.Millisecond, nil
		},
	}
	before, err := c.client.LiveEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	total, passed, err := s.checkSystemDNSNodes(t.Context(), 3)
	if err != nil || total != 1 || passed != 1 {
		t.Fatal(total, passed, err)
	}
	if after, err := c.client.LiveEndpoint(); err != nil || before != after {
		t.Fatal("moved endpoint")
	}
}

func systemDNSNodesInventory(t *testing.T) {
	s := &Server{store: testStoreAPI(t)}
	if total, passed, err := s.checkSystemDNSNodes(t.Context(), 2); err != nil || total != 0 || passed != 0 {
		t.Fatal(total, passed, err)
	}
	if _, _, err := s.checkSystemDNSNodes(t.Context(), 0); err == nil {
		t.Error("accepted missing budget")
	}
	if err := s.store.UpsertNode(store.Node{ID: "bad", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.checkSystemDNSNodes(t.Context(), 2); err == nil {
		t.Error("ignored incomplete node")
	}
	s.store.Close()
	if _, _, err := s.checkSystemDNSNodes(t.Context(), 2); err == nil {
		t.Fatal("ignored database failure")
	}
}
