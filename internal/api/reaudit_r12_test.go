package api

// reaudit_r12_test.go — R-12: публичный rollback страны сообщал откат, которого
// не было: ChangeClientCountry валидирует доступность прежней страны и молча
// падал, оставляя в БД новую страну.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestR12CountryRollbackRestoresUnavailableOldCountry(t *testing.T) {
	st := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(st, xc, "test", "example.test")
	srv.SetController(balancer.NewController(st, xc))
	code, err := st.CountryCode("NL")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CountryCode("DE"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClient(store.Client{Email: "country@example.test", UUID: "uuid", SubID: "country-review-sub", Country: "NL", CountryCode: code, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// Прежней ноды NL уже нет; DE есть, но лежит — назначение провалится.
	if err := st.UpsertNode(store.Node{ID: "review-de", Country: "DE", Host: "127.0.0.1", Port: 443, Enabled: true, Health: "down"}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.PublicClientCountry(w, httptest.NewRequest(http.MethodPost, "/sub/country-review-sub/country", strings.NewReader(`{"country":"DE"}`)), "country-review-sub")
	cl, err := st.GetClient("country@example.test")
	if err != nil {
		t.Fatal(err)
	}
	var resp struct {
		OK      bool   `json:"ok"`
		Country string `json:"country"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK {
		t.Fatalf("ожидалась ошибка назначения, получено: %s", w.Body.String())
	}
	if cl.Country != resp.Country {
		t.Fatalf("ответ обещает откат на %s, а в SQLite %s (откат провалился и был проигнорирован): %s",
			resp.Country, cl.Country, fmt.Sprint(w.Body.String()))
	}
}
