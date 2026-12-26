package routingapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/antifilter"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRoutingPreviewNormalized(t *testing.T) {
	st := newStore(t)
	before := st.GetSetting("always_rules", "")
	w := httptest.NewRecorder()
	body := `{"always":{"direct_ips":["192.0.2.1","192.0.2.1/32"],"proxy_ips":["192.0.2.1"]}}`
	New(st).RoutingMode(w, httptest.NewRequest("POST", "/api/routing/mode?preview=1", strings.NewReader(body)))
	var got struct {
		Always    routing.AlwaysRules
		Conflicts struct{ IPs []string }
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Always.DirectIPs) != 1 || got.Always.DirectIPs[0] != "192.0.2.1/32" || len(got.Conflicts.IPs) != 1 {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	if st.GetSetting("always_rules", "") != before {
		t.Fatal("preview persisted rules")
	}
}

func TestRoutingCountFailure(t *testing.T) {
	st := newStore(t)
	if _, err := st.DB().Exec(`ALTER TABLE nodes RENAME COLUMN enabled TO broken`); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST"} {
		w := httptest.NewRecorder()
		New(st).RoutingMode(w, httptest.NewRequest(method, "/api/routing/mode", strings.NewReader(`{"mode":"ru-direct"}`)))
		if w.Code != 500 || strings.Contains(w.Body.String(), `"solo"`) {
			t.Errorf("%s: node count failure reported as a route: %d %.100s", method, w.Code, w.Body)
		}
	}
	if st.RoutingMode() != "" {
		t.Fatal("saved despite failed node count")
	}
}

func TestRoutingModeRecountsAfterSync(t *testing.T) {
	for _, tc := range []struct {
		name, body, change, effective string
		initiallyEnabled              bool
	}{
		{"enabled", `{"mode":"ru-direct"}`, `UPDATE nodes SET enabled=1`, "ru-direct", false},
		{"disabled", `{"margin":true}`, `UPDATE nodes SET enabled=0`, "solo", true},
		{"unavailable", `{"mode":"ru-direct"}`, `ALTER TABLE nodes RENAME COLUMN enabled TO broken`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newStore(t)
			if err := st.UpsertNode(store.Node{ID: "n", Enabled: tc.initiallyEnabled}); err != nil {
				t.Fatal(err)
			}
			a := NewDeps(Deps{Store: st, Ctrl: func() *balancer.Controller {
				if _, err := st.DB().Exec(tc.change); err != nil {
					t.Fatal(err)
				}
				return nil
			}})
			w := httptest.NewRecorder()
			a.RoutingMode(w, httptest.NewRequest("POST", "/api/routing/mode", strings.NewReader(tc.body)))
			if tc.effective == "" {
				if w.Code != 500 || strings.Contains(w.Body.String(), `"effective"`) {
					t.Fatalf("failed recount: %d %.100s", w.Code, w.Body)
				}
				return
			}
			var got map[string]any
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["effective"] != tc.effective || got["has_nodes"] != (tc.effective != "solo") {
				t.Fatalf("HTTP %d effective=%v has_nodes=%v", w.Code, got["effective"], got["has_nodes"])
			}
		})
	}
}

func TestRoutingModeReceipt(t *testing.T) {
	st := newStore(t)
	var calls int
	ctrl := balancer.NewController(st, nil)
	a := NewDeps(Deps{Store: st, Ctrl: func() *balancer.Controller {
		calls++
		return ctrl
	}})
	for _, tc := range []struct {
		name, body  string
		wantSync    int
		wantApplied bool
	}{
		{"mode", `{"mode":"ru-direct"}`, 1, false},
		{"always", `{"always":{"direct_domains":["Example.com"]}}`, 1, false},
		{"margin", `{"margin":true}`, 1, false},
		{"mixed", `{"mode":"solo","dns":{"domestic":"1.1.1.1","remote":["8.8.8.8"]}}`, 1, false},
		{"dns", `{"dns":{"domestic":"","remote":[]}}`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0
			req := httptest.NewRequest("POST", "/api/routing/mode", strings.NewReader(tc.body))
			req.Header.Set("X-XKIT-Receipt", "routing")
			w := httptest.NewRecorder()
			a.RoutingMode(w, req)
			var got struct {
				OK      bool
				Applied *bool
				Mode    string
				Margin  bool
				Always  routing.AlwaysRules
				DNS     routing.DNSConfig
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.OK || got.Applied == nil || *got.Applied != tc.wantApplied || calls != tc.wantSync {
				t.Fatalf("receipt: HTTP %d ok=%v applied=%v sync calls=%d", w.Code, got.OK, got.Applied, calls)
			}
			if got.Mode != st.RoutingMode() || got.Margin != st.AntifilterMargin() || !reflect.DeepEqual(got.Always, st.AlwaysRules()) || !reflect.DeepEqual(got.DNS, st.DNSSettings()) {
				t.Fatal("response does not match stored policy")
			}
		})
	}
}

func TestRoutingDNSDefaults(t *testing.T) {
	st := newStore(t)
	custom := routing.DNSConfig{Domestic: "9.9.9.9", Remote: []string{"8.8.8.8"}}
	if err := st.SetDNSSettings(custom); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST"} {
		w := httptest.NewRecorder()
		New(st).RoutingMode(w, httptest.NewRequest(method, "/api/routing/mode", strings.NewReader(`{"dns":{"domestic":"","remote":[]}}`)))
		var got struct {
			DNS      routing.DNSConfig
			Defaults routing.DNSConfig `json:"dns_defaults"`
		}
		want := custom
		if method == "POST" {
			want = routing.DefaultDNS()
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got.Defaults, routing.DefaultDNS()) || !reflect.DeepEqual(got.DNS, want) {
			t.Errorf("%s: %d DNS=%v defaults=%v", method, w.Code, got.DNS, got.Defaults)
		}
	}
}

func TestRoutingSavedWithoutController(t *testing.T) {
	st := newStore(t)
	w := httptest.NewRecorder()
	New(st).RoutingMode(w, httptest.NewRequest("POST", "/api/routing/mode", strings.NewReader(`{"mode":"ru-direct"}`)))
	var got map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["ok"] != true || got["applied"] != false || got["mode"] != "ru-direct" || st.RoutingMode() != "ru-direct" {
		t.Fatalf("no controller: %d ok=%v applied=%v mode=%v", w.Code, got["ok"], got["applied"], got["mode"])
	}
}

func TestAntifilterRefreshReceipt(t *testing.T) {
	st := newStore(t)
	af := antifilter.NewManager(st, t.TempDir(), t.TempDir())
	af.HTTP.Transport = http.NewFileTransport(http.Dir(t.TempDir())) // Все источники недоступны, без сети.
	calls := 0
	a := NewDeps(Deps{Store: st, AF: func() *antifilter.Manager { return af }, Ctrl: func() *balancer.Controller {
		calls++
		return balancer.NewController(st, nil)
	}})
	for _, n := range []int{0, 1} {
		if err := st.SetAntifilterState(store.AntifilterState{PrefixCount: n}); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/api/routing/antifilter/refresh", nil)
		req.Header.Set("X-XKIT-Receipt", "routing")
		w := httptest.NewRecorder()
		a.AntifilterRefresh(w, req)
		var got struct {
			OK      bool
			Applied *bool
			State   store.AntifilterState
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.OK != (n != 0) || got.Applied == nil || *got.Applied || got.State.PrefixCount != n || calls != n {
			t.Errorf("prefixes=%d: HTTP %d ok=%v applied=%v sync calls=%d", n, w.Code, got.OK, got.Applied, calls)
		}
	}
}
