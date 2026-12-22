package balancer_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/clientsapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestAdsReceiptPublishedLevel(t *testing.T) {
	const email = "ads@example.com"
	for _, tc := range []struct {
		name             string
		level, published int
		enabled, applied bool
	}{
		{"superseded", 1, 2, true, false},
		{"matched", 1, 1, true, true},
		{"off", 0, 0, true, true},
		{"off superseded", 0, 2, true, false},
		{"disabled", 1, 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var st *store.Store
			// Restore the requested value after publication: a second SQL read would lie.
			st, ctrl, calls := balancer.AdsReceiptFixture(t, func() {
				if err := st.SetAdsBlock(email, tc.level); err != nil {
					t.Fatal(err)
				}
			})
			if err := st.UpsertClient(store.Client{Email: email, Enabled: tc.enabled, SubID: "fixture"}); err != nil {
				t.Fatal(err)
			}
			a := clientsapi.NewDeps(clientsapi.Deps{Store: st, Ctrl: func() *balancer.Controller {
				if got := st.AdsBlock(email); got != tc.level {
					t.Fatalf("before sync: saved level %d, want %d", got, tc.level)
				}
				if err := st.SetAdsBlock(email, tc.published); err != nil {
					t.Fatal(err)
				}
				return ctrl
			}})
			w := httptest.NewRecorder()
			body := fmt.Sprintf(`{"email":%q,"level":%d}`, email, tc.level)
			a.SetClientAdsBlock(w, httptest.NewRequest("POST", "/api/clients/ads-block", strings.NewReader(body)))
			var got map[string]any
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["applied"] != tc.applied || *calls != 1 {
				t.Fatalf("published=%d, syncs=%d, HTTP %d: %s", tc.published, *calls, w.Code, w.Body)
			}
		})
	}
}
