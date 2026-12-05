package api

// Тесты bug 1: GET /api/inbounds обязан возвращать in_sub, чтобы UI-чекбокс
// протокола (index.html: p.in_sub) отражал состояние подписки, а не был всегда
// пустым. Backend пишет in_sub (SetInboundInSub, toggleInbound для якоря) —
// список обязан его отдавать.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestListInboundsReturnsInSub(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	// два inbound: один в подписке, другой скрыт
	if err := st.UpsertInbound(store.Inbound{
		Tag: "preset-xhttp", Protocol: "vless", Port: 8444, Listen: "127.0.0.1",
		Network: "xhttp", Security: "reality", Enabled: true, InSub: true,
		Settings: `{}`, Stream: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(store.Inbound{
		Tag: "vless-reality", Protocol: "vless", Port: 443, Listen: "127.0.0.1",
		Network: "tcp", Security: "reality", Enabled: true, InSub: false,
		Settings: `{}`, Stream: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.listInbounds(rec, httptest.NewRequest(http.MethodGet, "/api/inbounds", nil))
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	byTag := map[string]any{}
	for _, p := range out {
		byTag[p["tag"].(string)] = p
	}
	// in_sub должен присутствовать и совпадать с БД
	if v, _ := byTag["preset-xhttp"].(map[string]any); v == nil {
		t.Fatal("preset-xhttp отсутствует в ответе")
	} else {
		if v["in_sub"] != true {
			t.Fatalf("preset-xhttp in_sub=%v, want true", v["in_sub"])
		}
	}
	if v, _ := byTag["vless-reality"].(map[string]any); v == nil {
		t.Fatal("vless-reality отсутствует в ответе")
	} else {
		if v["in_sub"] != false {
			t.Fatalf("vless-reality in_sub=%v, want false", v["in_sub"])
		}
	}
}
