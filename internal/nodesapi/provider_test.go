package nodesapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func providerStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.UpsertNode(store.Node{ID: "a", Name: "A", Host: "192.0.2.1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddNodeTraffic("a", 8<<30); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestProviderReleaseRetry(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		handler    func(*API, http.ResponseWriter, *http.Request)
	}{
		{"raise-threshold", `{"id":"a","limit_gb":10,"threshold":90}`, (*API).SetBilling},
		{"reset", `{"id":"a"}`, (*API).ResetBilling},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := providerStore(t)
			if err := st.SetNodeBilling("a", 10, 1, 1, 80); err != nil {
				t.Fatal(err)
			}
			post := func(xr *xray.Client, want int, wantApply bool) {
				t.Helper()
				// The server constructs a new API for every POST.
				applied := false
				a := NewDeps(Deps{Store: st, Ctrl: func() *balancer.Controller {
					applied = true
					return balancer.NewController(st, xr)
				}})
				w := httptest.NewRecorder()
				tc.handler(a, w, httptest.NewRequest("POST", "/", strings.NewReader(tc.body)))
				if w.Code != want || applied != wantApply {
					t.Fatalf("status=%d controller=%t, want %d/%t", w.Code, applied, want, wantApply)
				}
			}
			post(nil, 503, true)
			if b, err := st.ReadNodeBilling(t.Context(), "a"); err != nil || b.Limited() {
				t.Fatalf("release not saved: %+v, %v", b, err)
			}
			post(nil, 503, true)
			post(&xray.Client{}, 200, true) // No clients to reassign.
			post(nil, 200, false)
		})
	}
}

func TestProviderConfirmAfterDisconnect(t *testing.T) {
	st := providerStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, "POST", "/", nil)
	if err := st.SetNodeBilling("a", 10, 1, 1, 80); err != nil {
		t.Fatal(err)
	}
	cancel()
	w := httptest.NewRecorder()
	// No controller: the route must be attempted (503), not lost to a cancelled read (500).
	if New(st).confirmBudgetRoute(w, r, "a", "") || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("confirmation after disconnect: %d %s", w.Code, w.Body)
	}
}

// A persisted change is not proof that Xray stopped using the node.
func TestProviderTransitionReceipt(t *testing.T) {
	st := providerStore(t)
	a := New(st)
	c := balancer.NewController(st, nil)
	a.ctrl = func() *balancer.Controller { return c }
	post := func(handler http.HandlerFunc, body string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("status=%d want %d", w.Code, want)
		}
	}
	post(a.SetBilling, `{"id":"a","limit_gb":10,"threshold":90}`, 200)
	post(a.SetBilling, `{"id":"a","limit_gb":10,"threshold":80}`, 503)
	post(a.SetBilling, `{"id":"a","limit_gb":10,"threshold":80}`, 503)
	if !st.GetNodeBilling("a").Limited() {
		t.Fatal("limit not saved")
	}
	post(a.ResetBilling, `{"id":"a"}`, 503)
	if st.GetNodeBilling("a").Limited() {
		t.Fatal("not reset")
	}
}
