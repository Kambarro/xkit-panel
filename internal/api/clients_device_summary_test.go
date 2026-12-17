package api

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientDeviceSummary(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	for _, id := range []string{"a", "b"} {
		if err := st.UpsertClient(store.Client{Email: id, UUID: id, SubID: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetClientHWIDLimit("a", 5); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"private-one", "private-two", "private-one"} {
		if ok, _, err := st.RegisterDevice("a", id, "model", "ios"); err != nil || !ok {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	srv.clients(w, httptest.NewRequest("GET", "/api/clients", nil))
	var rows []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 2 || strings.Contains(w.Body.String(), "private-") {
		t.Fatal("invalid summary")
	}
	for i, want := range [][2]float64{{2, 5}, {0, 0}} {
		if rows[i]["device_count"] != want[0] || rows[i]["hwid_limit"] != want[1] {
			t.Errorf("row %d: count %v limit %v", i, rows[i]["device_count"], rows[i]["hwid_limit"])
		}
	}
}
