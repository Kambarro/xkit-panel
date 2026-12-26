package bot

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestTelegramProbeWithBusyPool(t *testing.T) {
	b, s := newTestBot(t, "")
	if err := s.UpsertNode(store.Node{ID: "node", Host: "node.invalid", SSHPort: 31234, Enabled: true, Health: "down"}); err != nil {
		t.Fatal(err)
	}
	finish := make(chan struct{})
	var dials, probes, calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "HTTP/1.1" || r.Host != "api.telegram.org" {
			t.Error("expected Telegram over HTTP/1.1")
		}
		if strings.HasSuffix(r.URL.Path, "/getMe") {
			probes.Add(1)
			io.WriteString(w, `{"ok":true,"result":{"is_bot":true,"username":"lab"}}`)
			return
		}
		calls.Add(1)
		w.(http.Flusher).Flush()
		select {
		case <-finish:
			io.WriteString(w, "done")
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	tr := b.tr
	defer tr.stop()
	open := tr.open
	tr.open = func(ctx context.Context, n tunnelNode) *http.Client {
		if n.ID == "" {
			return &http.Client{Transport: botRoundTrip(func(*http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			})}
		}
		c := open(ctx, n)
		pool := c.Transport.(*http.Transport)
		pool.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		pool.TLSClientConfig.ServerName = srv.Certificate().DNSNames[0]
		pool.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return new(net.Dialer).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}
		return c
	}
	tr.check(t.Context())
	life := tr.life
	request := func(ctx context.Context) (*http.Response, error) {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bottest/getUpdates", nil)
		if err != nil {
			t.Fatal(err)
		}
		return tr.do(r)
	}
	var bodies []io.ReadCloser
	for range 4 {
		resp, err := request(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		bodies = append(bodies, resp.Body)
	}
	if dials.Load() != 4 || calls.Load() != 4 {
		t.Fatalf("expected four busy connections, dials=%d calls=%d", dials.Load(), calls.Load())
	}
	if max := tr.client.Transport.(*http.Transport).MaxConnsPerHost; max != 5 {
		t.Errorf("node connection limit = %d, want 5", max)
	}
	for range 2 {
		tr.check(t.Context())
		if life.Err() != nil {
			t.Fatal("getMe dropped the active route with four busy HTTP/1.1 connections")
		}
	}
	if probes.Load() != 3 || dials.Load() != 5 {
		t.Fatalf("expected repeated getMe on one spare connection, probes=%d dials=%d", probes.Load(), dials.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if resp, err := request(ctx); err == nil {
		resp.Body.Close()
		t.Fatal("fifth ordinary request took the probe slot")
	}
	if ctx.Err() == nil || calls.Load() != 4 || life.Err() != nil {
		t.Fatal("canceled waiter sent a request or broke the route")
	}
	close(finish)
	for _, body := range bodies {
		if data, err := io.ReadAll(body); err != nil || string(data) != "done" {
			t.Fatalf("long request interrupted: %q, %v", data, err)
		}
	}
	next, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	resp, err := request(next)
	if err != nil {
		t.Fatal("EOF did not release a slot:", err)
	}
	resp.Body.Close()
}

func TestTelegramPoolWaiter(t *testing.T) {
	b, s := newTestBot(t, "")
	n := tunnelNode{ID: "node", Host: "node.invalid", Port: 31234}
	if err := s.UpsertNode(store.Node{ID: n.ID, Host: n.Host, SSHPort: n.Port, Enabled: true, Health: "down"}); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"switch", "stop", "budget"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tr := b.tr
				defer tr.stop()
				life, cancel := context.WithCancel(t.Context())
				calls := 0
				c := &http.Client{Transport: botRoundTrip(func(*http.Request) (*http.Response, error) {
					calls++
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("pending"))}, nil
				})}
				tr.publish("tunnel", c, n, life, cancel)
				r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.telegram.org/bottest/sendMessage", nil)
				if err != nil {
					t.Fatal(err)
				}
				var resp *http.Response
				for range 4 {
					resp, err = tr.do(r.Clone(t.Context()))
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
				}
				done := make(chan error, 1)
				go func() {
					res, err := tr.do(r)
					if err == nil {
						res.Body.Close()
					}
					done <- err
				}()
				synctest.Wait()
				switch event {
				case "switch":
					tr.publish("direct", c, tunnelNode{}, t.Context(), nil)
				case "stop":
					tr.stop()
				case "budget":
					// Simulate a changed tariff without an explicit revocation signal.
					if _, err := s.DB().Exec(`UPDATE nodes SET traffic_limit_gb=1, traffic_used_bytes=1073741824 WHERE id='node'`); err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
				}
				select {
				case err := <-done:
					if err == nil || calls != 4 || life.Err() == nil {
						t.Fatalf("stale route: calls=%d err=%v life=%v", calls, err, life.Err())
					}
				case <-time.After(time.Second):
					t.Fatal("waiter stuck")
				}
			})
		})
	}
}
