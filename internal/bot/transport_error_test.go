package bot

import (
	"context"
	"net/http"
	"testing"
)

func TestTelegramNodeListUnavailable(t *testing.T) {
	b, s := newTestBot(t, "")
	defer b.tr.stop()
	b.tr.open = func(ctx context.Context, n tunnelNode) *http.Client {
		return &http.Client{Transport: botRoundTrip(func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded })}
	}
	s.Close()
	b.tr.check(t.Context())
	if mode, host := b.TransportStatus(); mode != "nodes_error" || host != "" {
		t.Fatalf("database failure reported as %q %q", mode, host)
	}
}
