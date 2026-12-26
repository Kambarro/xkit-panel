package nodesapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"os/exec"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestCascadeDial(t *testing.T) {
	for i, host := range []string{"connectivitycheck.gstatic.com:443", "cp.cloudflare.com:443", "detectportal.firefox.com:443"} {
		var calls int
		elapsed, err := CheckCascadeHTTPS(t.Context(), CascadeAttempt{Target: i}, func(ctx context.Context, addr string) (net.Conn, error) {
			calls++
			if addr != host {
				t.Errorf("destination %q, want %q", addr, host)
			}
			return nil, errors.New("private dial details")
		})
		if calls != 1 || elapsed != 0 || err == nil || err.Error() == "private dial details" || errors.Is(err, ErrProbeUnavailable) {
			t.Fatalf("target %d: calls=%d, duration=%v, error=%v", i, calls, elapsed, err)
		}
	}
	for _, i := range []int{-1, 3} {
		if _, err := CheckCascadeHTTPS(t.Context(), CascadeAttempt{Target: i}, func(context.Context, string) (net.Conn, error) { t.Fatal("invalid target dialed"); return nil, nil }); !errors.Is(err, ErrProbeUnavailable) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	c, p := net.Pipe()
	defer p.Close()
	if elapsed, err := CheckCascadeHTTPS(ctx, CascadeAttempt{Target: 1}, func(context.Context, string) (net.Conn, error) { return c, nil }); elapsed != 0 || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrProbeUnavailable) {
		t.Fatal(elapsed, err)
	}
}

func TestCascadeOutbound(t *testing.T) {
	for _, kind := range []tunnel.Transport{tunnel.TCPReality, tunnel.XHTTPReality, tunnel.WSTLS, tunnel.GRPCTLS, tunnel.Hysteria2} {
		for _, host := range []string{"192.0.2.1", "2001:db8::1", "node.example.org"} {
			p := tunnel.Params{Host: host, Port: 8443, Transport: kind, SNI: "site.example.org", UUID: "user", PublicKey: "key", ShortID: "1122", Hy2Pass: "secret", Hy2Obfs: "mask", MTU: 1400}
			ob, _ := p.MasterOutbound("node")
			want, _ := json.Marshal(ob)
			if kind != tunnel.Hysteria2 && host == "node.example.org" {
				ob["settings"] = map[string]any{"vnext": []any{map[string]any{"address": host, "port": 8443, "users": []any{map[string]any{"id": p.UUID, "flow": "", "encryption": "none"}}}}}
			}
			before, _ := json.Marshal(ob)
			if got := cascadeOutbound(ob, p.Port); !bytes.Equal(got, want) {
				t.Errorf("%s %s: changed transport", kind, host)
			}
			if after, _ := json.Marshal(ob); !bytes.Equal(after, before) {
				t.Fatal("mutated input")
			}
			if cascadeOutbound(ob, 443) != nil || cascadeOutbound(ob, 0) != nil {
				t.Error("accepted stale port")
			}
		}
	}
}

func TestCascadeInvalid(t *testing.T) {
	ob, _ := (tunnel.Params{Host: "node.example.org", Port: 8443, Transport: tunnel.Hysteria2, SNI: "site.example.org", Hy2Pass: "secret", Hy2Obfs: "mask"}).MasterOutbound("node")
	ep := ob["settings"].(map[string]any)
	st := ob["streamSettings"].(map[string]any)
	tls := st["tlsSettings"].(map[string]any)
	hy := st["hysteriaSettings"].(map[string]any)
	for _, tt := range []struct {
		m map[string]any
		k string
		v any
	}{
		{ep, "address", "::ffff:127.0.0.1"}, {ep, "address", "bad:443"}, {ep, "address", "/tmp/file"}, {ep, "address", "10.10.10.256"}, {ep, "port", 8443.25},
		{ob, "protocol", "freedom"}, {ob, "proxySettings", map[string]any{}}, {st, "network", "ws"}, {st, "sockopt", map[string]any{"dialerProxy": "other"}},
		{st, "xhttpSettings", map[string]any{"downloadSettings": map[string]any{}}}, {st, "finalmask", map[string]any{"udp": []any{map[string]any{"type": "udphop"}}}},
		{tls, "serverName", ""}, {tls, "allowInsecure", true}, {tls, "alpn", []string{"h2"}}, {hy, "auth", ""}, {hy, "Auth", "wrong"}, {hy, "version", 1},
	} {
		old, had := tt.m[tt.k]
		tt.m[tt.k] = tt.v
		if cascadeOutbound(ob, 8443) != nil {
			t.Errorf("accepted %s", tt.k)
		}
		if !had {
			delete(tt.m, tt.k)
		} else {
			tt.m[tt.k] = old
		}
	}
}
func TestCascadeLocalErrors(t *testing.T) {
	for _, e := range []error{ErrProbeUnavailable, syscall.EMFILE, syscall.ENFILE, syscall.ENOMEM, syscall.ENOBUFS, context.Canceled} {
		_, err := CheckCascadeHTTPS(t.Context(), CascadeAttempt{Target: 0}, func(context.Context, string) (net.Conn, error) { return nil, e })
		if !errors.Is(err, ErrProbeUnavailable) {
			t.Errorf("local error %v became a network failure", e)
		}
	}
	if _, err := CheckCascade(t.Context(), nil, 443, CascadeAttempt{Target: 0}, false); !errors.Is(err, ErrProbeUnavailable) {
		t.Error("invalid data")
	}
}

func TestCascadePoolBound(t *testing.T) {
	p := cascadePool{limit: 2, ttl: time.Minute}
	a, b, c := [32]byte{1}, [32]byte{2}, [32]byte{3}
	ctx := t.Context()
	wa, wb := p.acquire(ctx, a, false), p.acquire(ctx, b, false)
	if wa == nil || wb == nil || p.acquire(ctx, a, true) != nil || p.acquire(ctx, c, false) != nil {
		t.Fatal("busy worker evicted")
	}
	if _, err := p.probe(t.Context(), []byte("unused"), CascadeAttempt{Target: 0}, false); !errors.Is(err, ErrProbeUnavailable) {
		t.Error("overload")
	}
	p.release(b, wb, false)
	wc := p.acquire(ctx, c, false)
	if wc == nil || len(p.workers) != 2 || p.workers[b] != nil {
		t.Fatal("idle worker not evicted")
	}
	p.release(a, wa, true)
	p.release(c, wc, true)
}

func TestCascadePoolDelayedWait(t *testing.T) {
	p := cascadePool{limit: 2, ttl: time.Minute}
	raw := []byte("stalled")
	a, b := sha256.Sum256(raw), [32]byte{2}
	w := p.acquire(t.Context(), a, false)
	cmd := exec.CommandContext(t.Context(), "sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.process, w.done = cmd.Process, make(chan struct{})
	defer func() {
		close(w.done) // delay publishing Wait until all assertions finish
		p.cleanupWorker(t, a)
	}()
	released := make(chan struct{})
	go func() {
		p.release(a, w, true)
		close(released)
	}()
	if err := cmd.Wait(); err == nil {
		t.Fatal("worker was not killed")
	}
	other := make(chan *cascadeWorker, 1)
	go func() { other <- p.acquire(t.Context(), b, false) }()
	select {
	case wb := <-other:
		if wb == nil {
			t.Fatal("unrelated slot unavailable")
		}
		defer p.release(b, wb, true)
	case <-time.After(time.Second):
		t.Fatal("blocked unrelated acquisition during Wait")
	}
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("stalled release")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.probe(ctx, raw, CascadeAttempt{Target: 0}, true); !errors.Is(err, ErrProbeUnavailable) || time.Since(start) > 80*time.Millisecond {
		t.Error("stalled replacement ignored probe deadline")
	}
	if p.acquire(t.Context(), a, true) != nil || p.acquire(t.Context(), [32]byte{3}, false) != nil {
		t.Fatal("worker slot reused before Wait")
	}
}

func TestCascadeFallback(t *testing.T) {
	for _, kind := range []string{"ordinaryWins", "thirdWins", "localThenSuccess", "localThenTimeout", "twoTimeouts", "cancel", "late"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, stop := context.WithTimeout(t.Context(), time.Second)
				defer stop()
				var done [3]bool
				stage := CascadeAttempt{Target: 1, Fallback: true}
				d, e := stage.run(ctx, func(c context.Context, i int) (time.Duration, error) {
					defer func() { done[i] = true }()
					if i == 1 && (kind == "localThenTimeout" || kind == "localThenSuccess") {
						return 0, ErrProbeUnavailable
					}
					if kind == "cancel" {
						stop()
					}
					if i == 2 && kind == "late" {
						<-c.Done()
						return time.Millisecond, nil
					}
					if i == 1 && kind == "ordinaryWins" || i == 2 && (kind == "thirdWins" || kind == "localThenSuccess") {
						time.Sleep(time.Second / 4)
						return time.Second / 4, nil
					}
					<-c.Done()
					return 0, c.Err()
				})
				if done != [3]bool{false, true, true} {
					t.Fatal("wrong pair or outstanding worker", done)
				}
				switch kind {
				case "ordinaryWins", "thirdWins", "localThenSuccess":
					if e != nil || d != time.Second/4 || time.Since(start) != d {
						t.Fatal("did not cancel slow sibling", d, e, time.Since(start))
					}
				case "twoTimeouts":
					if e == nil || errors.Is(e, ErrProbeUnavailable) || d != 0 || time.Since(start) != time.Second {
						t.Fatal("not a single confirmed network failure", d, e)
					}
				default:
					if d != 0 || !errors.Is(e, ErrProbeUnavailable) {
						t.Fatal("inconclusive fallback counted", d, e)
					}
				}
			})
		})
	}
}
