package bot

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

type botRoundTrip func(*http.Request) (*http.Response, error)

func (f botRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTelegramProxy(t *testing.T) {
	const proxy = "http://127.0.0.1:18080"
	// net/http caches the environment once per process.
	if os.Getenv("XKIT_TEST_BOT_PROXY") == "" {
		for _, bypass := range []string{"", "api.telegram.org"} {
			cmd := exec.Command(os.Args[0], "-test.run=^TestTelegramProxy$")
			cmd.Env = append(os.Environ(), "XKIT_TEST_BOT_PROXY=1", "HTTPS_PROXY="+proxy, "NO_PROXY="+bypass, "no_proxy=")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("NO_PROXY=%q: %v\n%s", bypass, err, out)
			}
		}
		return
	}
	b, _ := newTestBot(t, "")
	ssh := b.tr.open(t.Context(), tunnelNode{ID: "node"}).Transport.(*http.Transport)
	if ssh.Proxy != nil || ssh.DialContext == nil {
		t.Fatal("SSH must use its own dialer without a proxy")
	}
	direct := b.tr.open(t.Context(), tunnelNode{}).Transport.(*http.Transport)
	if direct.Proxy == nil {
		t.Fatal("direct transport ignores proxy environment")
	}
	req, err := http.NewRequest(http.MethodPost, "https://api.telegram.org/", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := direct.Proxy(req)
	if os.Getenv("NO_PROXY") != "" {
		if err != nil || got != nil {
			t.Error("direct transport ignored NO_PROXY")
		}
	} else if err != nil || got == nil || got.String() != proxy {
		t.Error("direct transport ignored HTTPS_PROXY")
	}
}

func TestTelegramStopDuringInitialCheck(t *testing.T) {
	b, _ := newTestBot(t, "")
	// Never let an accidentally pre-published client reach the network.
	if c := b.tr.client; c != nil {
		c.Transport = botRoundTrip(func(*http.Request) (*http.Response, error) {
			t.Error("request sent before getMe succeeded")
			return nil, errors.New("unexpected request")
		})
	}
	started, canceled := make(chan struct{}), make(chan struct{})
	b.tr.open = func(context.Context, tunnelNode) *http.Client {
		return &http.Client{Transport: botRoundTrip(func(r *http.Request) (*http.Response, error) {
			if !strings.HasSuffix(r.URL.Path, "/getMe") {
				t.Error("unexpected request during initial check")
				return nil, errors.New("unexpected request")
			}
			close(started)
			<-r.Context().Done()
			close(canceled)
			return nil, r.Context().Err()
		})}
	}
	b.Start(t.Context())
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		b.Stop()
		t.Fatal("getMe did not start")
	}
	if err := b.SendText(t.Context(), 1, "test"); err == nil {
		t.Error("send succeeded during initial check")
	}
	b.Stop()
	select {
	case <-canceled:
	default:
		t.Error("Stop returned before getMe exited")
	}
	if mode, _ := b.TransportStatus(); mode != "offline" {
		t.Errorf("after Stop: %s", mode)
	}
}

func TestTelegramStopWaitsForCommands(t *testing.T) {
	_, st := newTestBot(t, "")
	synctest.Test(t, func(t *testing.T) {
		b := New("test", 1, st, "")
		started, release := make(chan struct{}), make(chan struct{})
		b.tr.open = func(context.Context, tunnelNode) *http.Client {
			return &http.Client{Transport: botRoundTrip(func(r *http.Request) (*http.Response, error) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/getMe"):
					body := `{"ok":true,"result":{"is_bot":true,"username":"lab"}}`
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
				case strings.HasSuffix(r.URL.Path, "/deleteMyCommands"):
					close(started)
					<-release
				}
				<-r.Context().Done()
				return nil, r.Context().Err()
			})}
		}
		b.Start(t.Context())
		<-started
		stopped := make(chan struct{})
		go func() {
			b.Stop()
			close(stopped)
		}()
		synctest.Wait()
		select {
		case <-stopped:
			t.Error("Stop returned while setCommands was still running")
		default:
		}
		close(release)
		<-stopped
	})
}

func TestTelegramChannels(t *testing.T) {
	b, s := newTestBot(t, "")
	tr := b.tr
	defer tr.stop()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range []string{"first", "second"} {
		must(s.UpsertNode(store.Node{ID: id, Host: id + ".invalid", SSHPort: 31234 + i, Priority: i + 1, Enabled: true, Health: "down", TunnelCfg: `{}`}))
	}
	direct, first, second := 503, 503, 200
	var calls []string
	var active context.Context
	tr.open = func(ctx context.Context, n tunnelNode) *http.Client {
		if n.ID == "second" {
			active = ctx
		}
		return &http.Client{Transport: botRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "api.telegram.org" || r.URL.Scheme != "https" {
				t.Fatal("wrong host")
			}
			calls = append(calls, n.ID)
			code := map[string]int{"": direct, "first": first, "second": second}[n.ID]
			if !strings.HasSuffix(r.URL.Path, "/getMe") {
				t.Fatal("unexpected API request")
			}
			body := `{"ok":true,"result":{"id":123,"is_bot":true,"username":"lab"}}`
			if code == 401 {
				body = `{"ok":false,"error_code":401}`
			}
			if code == 201 {
				code = 200
				body = `<html>not Telegram</html>`
			}
			if code == 0 {
				return nil, errors.New("offline")
			}
			return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})}
	}
	check := func(mode, host, want string) {
		t.Helper()
		calls = nil
		tr.check(t.Context())
		m, h := tr.status()
		if mode != m || host != h || strings.Join(calls, ",") != want {
			t.Fatalf("status %q/%q; probes %q", m, h, calls)
		}
	}
	check("tunnel", "second.invalid", ",first,second")
	check("tunnel", "second.invalid", ",second")
	must(s.SetNodeBilling("second", 10, 1, 1, 80))
	crossed, err := s.AddNodeTrafficAndCheckLimit("second", 8<<30)
	must(err)
	if !crossed {
		t.Fatal("missing crossing")
	}
	select {
	case <-active.Done():
	case <-time.After(time.Second):
		t.Fatal("current channel was not closed at limit")
	}
	if _, err = b.api(t.Context(), "sendMessage", url.Values{}); err == nil || strings.Contains(err.Error(), b.token) {
		t.Fatal("stale channel or secret in error")
	}
	first = 200
	check("tunnel", "first.invalid", ",first")
	must(s.SetNodeBilling("first", 1, 1, 1))
	must(s.AddNodeTraffic("first", 1<<30))
	check("no_nodes", "", "")
	must(s.ResetNodeBillingPeriod("second", 1))
	check("tunnel", "second.invalid", ",second")
	old := active
	_, err = s.DB().Exec(`UPDATE nodes SET ssh_port=32000 WHERE id='second'`)
	must(err)
	check("tunnel", "second.invalid", ",second")
	if old.Err() == nil || tr.current.Port != 32000 {
		t.Fatal("stale endpoint")
	}
	direct = 200
	check("direct", "", "")
	if active.Err() == nil {
		t.Fatal("direct did not close SSH")
	}
	direct = 401
	check("invalid_token", "", "")
	direct = 201
	second = 0
	check("offline", "", ",second")
	if _, err = s.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id='second'`); err != nil {
		t.Fatal(err)
	}
	check("no_nodes", "", "")
}
