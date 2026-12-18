package nodesapi

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestSurveyRejectsInvalidFamily(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := New(st)
	w := httptest.NewRecorder()
	a.SurveyStart(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"missing","family":"ipv7"}`)))
	if w.Code != 400 {
		t.Fatalf("unknown family: %d", w.Code)
	}
}
func TestBestTransportFamily(t *testing.T) {
	var r []SurveyResult
	if err := json.Unmarshal([]byte(`[{"family":"ipv4","transport":"ws-tls","download_mbps":10,"ok":true},{"family":"ipv6","transport":"awg","download_mbps":50,"ok":true,"skipped":true}]`), &r); err != nil {
		t.Fatal(err)
	}
	if got := BestTransport(r); got != "ws-tls" {
		t.Errorf("skipped transport cannot win: %q", got)
	}
}
