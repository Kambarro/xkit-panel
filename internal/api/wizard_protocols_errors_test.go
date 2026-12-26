package api

// Тесты bug 2: wizardProtocols не должен терять errors от applyProtocolPresets.
// При частичном сбое — HTTP не-2xx с информативным JSON {ok:false, errors, created},
// чтобы JS мастера показал ошибки и не переходил к следующему шагу.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestWizardProtocolsNon2xxOnPresetError(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	// amnezia на свежем store: GetAWGServer → sql: no rows → applyProtocolPresets
	// добавляет ошибку. Раньше wizardProtocols возвращал 200 даже при непустом errs.
	body := strings.NewReader(`{"selected":["amnezia"]}`)
	rec := httptest.NewRecorder()
	srv.wizardProtocols(rec, httptest.NewRequest(http.MethodPost, "/api/wizard/protocols", body))
	if rec.Code < 400 {
		t.Fatalf("ожидался не-2xx, получили %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if ok, _ := resp["ok"].(bool); ok {
		t.Fatal("ok=true при наличии ошибок")
	}
	errs, _ := resp["errors"].([]any)
	if len(errs) == 0 {
		t.Fatalf("errors пуст при сбое пресета, body=%s", rec.Body.String())
	}
	// ошибка должна упоминать имя пресета
	joined := ""
	for _, e := range errs {
		joined += e.(string)
	}
	if !strings.Contains(joined, "amnezia") {
		t.Fatalf("ошибка не называет пресет: %v", errs)
	}
}

func TestWizardProtocols2xxWhenNoErrors(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	// preset-xhttp уже создан в БД → applyProtocolPresets идемпотентно пропустит →
	// errs пуст → 200 ok.
	if err := st.UpsertInbound(store.Inbound{
		Tag: "preset-xhttp", Protocol: "vless", Port: 8444, Listen: "127.0.0.1",
		Network: "xhttp", Security: "reality", Enabled: true, InSub: true,
		Settings: `{}`, Stream: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	body := strings.NewReader(`{"selected":["xhttp"]}`)
	rec := httptest.NewRecorder()
	srv.wizardProtocols(rec, httptest.NewRequest(http.MethodPost, "/api/wizard/protocols", body))
	if rec.Code >= 400 {
		t.Fatalf("ожидался 2xx без ошибок, получили %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("ok=false без ошибок: %s", rec.Body.String())
	}
}

func TestWizardHysteriaRunsInXray(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "test", "test.invalid")
	rec := httptest.NewRecorder()
	srv.wizardProtocols(rec, httptest.NewRequest(http.MethodGet, "/api/wizard/protocols", nil))
	var response struct {
		Protocols []struct {
			ID     string `json:"id"`
			RAM    int    `json:"ram_mb"`
			Light  bool   `json:"light"`
			RU     string `json:"desc_ru"`
			EN     string `json:"desc_en"`
			CostRU string `json:"cost_ru"`
			CostEN string `json:"cost_en"`
		} `json:"protocols"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, p := range response.Protocols {
		if p.ID != "hysteria2" {
			continue
		}
		if p.RAM != 0 || p.Light || p.CostRU == "" || p.CostEN == "" {
			t.Errorf("expected a load warning without a fixed RAM estimate: %+v", p)
		}
		for _, text := range []string{p.RU + " " + p.CostRU, p.EN + " " + p.CostEN} {
			if !strings.Contains(text, "Xray") || strings.Contains(text, "30") || strings.Contains(text, "демон") || strings.Contains(text, "daemon") {
				t.Errorf("incorrect Hysteria2 description: %q", text)
			}
		}
		return
	}
	t.Fatal("missing Hysteria2 preset")
}
