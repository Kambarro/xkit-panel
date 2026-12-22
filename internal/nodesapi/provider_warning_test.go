package nodesapi

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodeWarningOverride(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNode(store.Node{ID: "a", Name: "A", Host: "192.0.2.1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeBilling("a", 10, 17, 1.5, 97); err != nil {
		t.Fatal(err)
	}
	if err := st.AddNodeTraffic("a", 8<<30); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	call := func(body string, status int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		if body == "" {
			a.Billing(w, httptest.NewRequest("GET", "/?id=a", nil))
		} else {
			handler := a.SetBilling
			if strings.Contains(body, `"warning_pct"`) {
				handler = a.SetBillingWarning
			}
			handler(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		}
		if w.Code != status {
			t.Fatalf("%s: %d want %d", body, w.Code, status)
		}
		d := map[string]any{}
		if status == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	check := func(local, global float64) {
		t.Helper()
		d := call("", 200)
		if d["warning_pct"] != local || d["default_warning_pct"] != global || d["limit_gb"] != 10.0 || d["threshold"] != 97.0 || d["used_bytes"] != float64(8<<30) || d["reset_day"] != 17.0 || d["multiplier"] != 1.5 {
			t.Fatal(d)
		}
	}
	check(0, 80)
	for _, bad := range []string{"-1", "101", "null", "2.5", `"3"`} {
		call(`{"id":"a","warning_pct":`+bad+`}`, 400)
	}
	call(`{"id":"a","warning_pct":85,"limit_gb":0}`, 400)
	call(`{"id":"missing","warning_pct":86}`, 404)
	d := call(`{"id":"a","warning_pct":85}`, 200)
	if d["id"] != "a" || d["warning_pct"] != 85.0 || d["ok"] != true {
		t.Fatal(d)
	}
	if err := st.SetSetting("bal_node_alert_pct", "91"); err != nil {
		t.Fatal(err)
	}
	check(85, 91)
	call(`{"id":"a","limit_gb":10,"threshold":97,"reset_day":17,"multiplier":1.5}`, 200)
	check(85, 91)
	call(`{"id":"a","warning_pct":0}`, 200)
	check(0, 91)
}
