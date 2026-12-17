package api

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestOwnerNetworkPreview(t *testing.T) {
	st := testStoreAPI(t)
	h := NewServer(st, nil, "qa", "example.invalid").Router()
	post := func(path, body string, want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/api/routing/mode"+path, strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("status %d want %d: %.100s", w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	body := `{"always":{"direct_ips":["192.0.2.0/24","2001:db8::1","2001:db8::1/128"],"proxy_ips":["192.0.2.7","2001:db8::/48"],"direct_domains":["shop.example"],"block_domains":["Sub.Shop.Example"],"block_ips":["192.0.2.9"],"block_torrent":true}}`
	before := st.GetSetting("always_rules", "")
	report := post("?preview=1", body, 200)
	if st.GetSetting("always_rules", "") != before {
		t.Fatal("preview persisted")
	}
	if !strings.Contains(report, `"ips":["192.0.2.7/32","2001:db8::/48"]`) {
		t.Fatalf("no conflict: %.200s", report)
	}
	if !strings.Contains(report, `"blocks":["sub.shop.example","192.0.2.9/32"]`) {
		t.Fatalf("missing block warning: %s", report)
	}
	post("", body, 200)
	post("", `{"mode":"solo"}`, 200)
	ar := st.AlwaysRules()
	if !ar.BlockTorrent || !slices.Equal(ar.BlockIPs, []string{"192.0.2.9/32"}) || !slices.Equal(ar.BlockDomains, []string{"sub.shop.example"}) {
		t.Fatal("block not persisted", ar)
	}
	_, direct := ar.DirectTokens()
	_, proxy := ar.ProxyTokens()
	if !slices.Equal(direct, []string{"192.0.2.0/24", "2001:db8::1/128"}) || !slices.Equal(proxy, []string{"192.0.2.7/32", "2001:db8::/48"}) {
		t.Fatal(direct, proxy)
	}
	saved := st.GetSetting("always_rules", "")
	post("", `{"always":{"block_ips":["::/0"]}}`, 400)
	post("", `{"always":{"block_domains":["*.example"]}}`, 400)
	for _, bad := range []string{"192.0.2.9/24", "::/0", "0.0.0.0/0", "10.0.0.0/33", "fe80::1%lo", "::ffff:192.0.2.1", "bad"} {
		post("", `{"always":{"direct_ips":["`+bad+`"]}}`, 400)
		if st.GetSetting("always_rules", "") != saved {
			t.Fatal("partial write")
		}
	}
}
