package api

import (
	"encoding/base64"
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestOwnerGroupedLinks(t *testing.T) {
	st := testStoreAPI(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertNode(store.Node{ID: "nl", Enabled: true, Host: "127.0.0.1"}))
	must(st.UpsertClient(store.Client{Email: "owner@test", UUID: "test", SubID: "test", Enabled: true}))
	must(st.SetAdsBlock("owner@test", 2))
	ar := routing.AlwaysRules{DirectDomains: []string{"example.test", "mc.yandex.ru"}, ProxyDomains: []string{"ad.example.test", "manual.ru", "notexample.test"}, DirectCategories: []string{"geosite:github"}, ProxyCategories: []string{"geosite:github", "geosite:telegram"}}
	must(st.SetAlwaysRules(ar))
	srv := NewServer(st, nil, "test", "example.invalid")
	h := srv.Router()
	for _, mode := range []string{"ru-direct", "solo"} {
		must(st.SetRoutingMode(mode))
		for _, path := range []string{"/api/clients/routing", "/api/clients/routing/deeplink"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path+"?email=owner@test", nil))
			var payload struct{ Deeplink string }
			must(json.Unmarshal(w.Body.Bytes(), &payload))
			_, token, _ := strings.Cut(payload.Deeplink, "/onadd/")
			raw, err := base64.RawURLEncoding.DecodeString(token)
			must(err)
			var cfg struct{ DirectSites, ProxySites, BlockSites []string }
			must(json.Unmarshal(raw, &cfg))
			if !slices.Contains(cfg.DirectSites, "domain:example.test") || !slices.Contains(cfg.ProxySites, "domain:manual.ru") || !slices.Contains(cfg.ProxySites, "domain:notexample.test") || slices.Contains(cfg.ProxySites, "domain:ad.example.test") || strings.Contains(strings.Join(cfg.ProxySites, ","), "github") || slices.Contains(cfg.BlockSites, "domain:mc.yandex.ru") || !slices.Contains(cfg.BlockSites, "domain:hotjar.com") {
				t.Errorf("%s %s: owner overrides or ads incorrect", mode, path)
			}
		}
	}
	if len(routing.AlwaysConflicts(st.AlwaysRules()).Domains) != 1 {
		t.Error("lost persisted conflict")
	}
}
