package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// The editor needs the raw override (including inherited zero), not the
// effective MTU used in a generated profile. A rejected write is not a save.
func TestGuideManualClientMTU(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewServer(st, nil, "test", "example.invalid")
	if err = st.UpsertClient(store.Client{Email: "demo", UUID: "demo", SubID: "demo", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetDefaultClientMTU(1310)
	save := func(n int, code int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.setClientMTU(w, httptest.NewRequest("POST", "/api/clients/mtu", strings.NewReader(fmt.Sprintf(`{"email":"demo","mtu":%d}`, n))))
		if w.Code != code {
			t.Errorf("save %d: HTTP %d want %d", n, w.Code, code)
		}
	}
	check := func(raw, effective int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.clients(w, httptest.NewRequest("GET", "/api/clients", nil))
		var list []struct {
			MTU *int `json:"mtu"`
		}
		if json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) != 1 || list[0].MTU == nil || *list[0].MTU != raw {
			t.Errorf("missing or incorrect override, want %d", raw)
		}
		if st.ClientMTU("demo") != effective {
			t.Errorf("wrong effective value, want %d", effective)
		}
	}
	save(1250, 200)
	check(1250, 1250)
	save(999, 400)
	check(1250, 1250)
	save(0, 200)
	check(0, 1310)
	if _, err = st.DB().Exec(`PRAGMA query_only=ON`); err != nil {
		t.Fatal(err)
	}
	save(1260, 500)
	check(0, 1310)
}
