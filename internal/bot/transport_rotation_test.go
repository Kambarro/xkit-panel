package bot

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestTelegramFourthCandidateOnNextTick(t *testing.T) {
	b, s := newTestBot(t, "")
	defer b.tr.stop()
	for i, id := range []string{"first", "second", "third", "fourth"} {
		n := store.Node{ID: id, Host: id + ".invalid", SSHPort: 22, Priority: i + 1, Enabled: true, Health: "alive", TunnelCfg: `{}`}
		if err := s.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	var probes []string
	b.tr.open = func(_ context.Context, n tunnelNode) *http.Client {
		return &http.Client{Transport: botRoundTrip(func(r *http.Request) (*http.Response, error) {
			if !strings.HasSuffix(r.URL.Path, "/getMe") {
				t.Fatal("unexpected API request")
			}
			probes = append(probes, n.ID)
			if n.ID != "fourth" {
				return nil, errors.New("offline")
			}
			body := `{"ok":true,"result":{"is_bot":true,"username":"lab"}}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
	}

	b.tr.check(t.Context())
	if mode, host := b.TransportStatus(); mode != "offline" || host != "" || !slices.Equal(probes, []string{"", "first", "second", "third"}) {
		t.Fatalf("first tick: status %q/%q; probes %q", mode, host, probes)
	}
	probes = nil
	b.tr.check(t.Context())
	if mode, host := b.TransportStatus(); mode != "tunnel" || host != "fourth.invalid" || !slices.Equal(probes, []string{"", "fourth"}) {
		t.Fatalf("second tick: status %q/%q; probes %q", mode, host, probes)
	}
}
