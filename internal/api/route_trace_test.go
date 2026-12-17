package api

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRouteTraceHTTP(t *testing.T) {
	st := testStoreAPI(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	xc := startTestXray(t)
	srv := NewServer(st, xc, "qa", "example.invalid")
	srv.SetController(balancer.NewController(st, xc))
	h := srv.Router()
	must(st.UpsertClient(store.Client{Email: "trace@local", UUID: "SECRET-UUID", SubID: "SECRET-SUB", Country: "NL", Enabled: true}))
	must(st.UpsertNode(store.Node{ID: "nr", Name: "Fixture", Host: "SECRET-HOST", TunnelCfg: "SECRET-CFG", Health: "alive", Country: "NL", Enabled: true}))
	must(st.SetRoutingMode("antifilter"))
	must(st.SetAntifilterState(store.AntifilterState{Source: "live", Sources: []string{"ipresolve", "community", "SECRET"}, PrefixCount: 10, Domains: 7, ETags: map[string]string{"geosite": "SECRET"}}))
	cfg, err := xray.ParseRoutingConfig(`{"rules":[{"type":"field","domain":["domain:probe.example"],"outboundTag":"nr"}]}`)
	must(err)
	must(xc.ReplaceRules(t.Context(), cfg.Rule, nil))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/api/routing/trace", strings.NewReader(`{"email":"trace@local","target":"PROBE.example."}`)))
	var got map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || strings.Contains(w.Body.String(), "SECRET") || !strings.Contains(w.Body.String(), "Fixture") || !strings.Contains(w.Body.String(), "ipresolve") || got["target"] != "probe.example" {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestRouteTracePacket(t *testing.T) {
	st := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(st, xc, "qa", "example.invalid")
	srv.SetController(balancer.NewController(st, xc))
	h := srv.Router()
	cfg, err := xray.ParseRoutingConfig(`{"rules":[{"type":"field","user":["test@local"],"outboundTag":"client-only"},{"type":"field","network":"udp","port":"53","outboundTag":"blackhole"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if err = xc.ReplaceRules(t.Context(), cfg.Rule, nil); err != nil {
		t.Fatal(err)
	}
	for b, want := range map[string]string{`{"target":"192.0.2.1","network":"udp","port":53}`: "blackhole", `{"target":"192.0.2.1","network":"tcp","port":53}`: "direct", `{"target":"probe.example","network":"udp","port":443}`: "direct"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/api/routing/trace", strings.NewReader(b)))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"live":"`+want+`"`) || !strings.Contains(w.Body.String(), `"ads_block":null`) {
			t.Fatalf("%s: %d %s", b, w.Code, w.Body.String())
		}
	}
}
func TestRouteTraceEndpoint(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertClient(store.Client{Email: "test@local", UUID: "SECRET-UUID", SubID: "SECRET-SUB", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	h := NewServer(st, nil, "qa", "example.invalid").Router()
	for body, want := range map[string]int{`{}`: 400, `{"target":"example.org","port":0}`: 400, `{"target":"example.org","port":65536}`: 400, `{"target":"example.org","network":"icmp"}`: 400, `{"email":"test@local","target":"https://vk.com/x"}`: 400, `{"email":"test@local","target":"192.0.2.0/24"}`: 400, `{"email":"test@local","target":"vk.com","save":true}`: 400, `{"email":"test@local","target":"vk.com"}{}`: 400, `{"email":"missing","target":"vk.com"}`: 404, `{"email":"test@local","target":"vk.com"}`: 503} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/api/routing/trace", strings.NewReader(body)))
		if w.Code != want || strings.Contains(w.Body.String(), "SECRET") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s got %d want %d", body, w.Code, want)
		}
	}
}
