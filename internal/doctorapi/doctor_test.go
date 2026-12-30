package doctorapi

// Тесты обезличивания отчёта для комьюнити: IP, email и домены не должны
// утекать; хвост лога Xray (посещённые домены) удаляется целиком.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSanitizeStrMasksSensitive(t *testing.T) {
	in := "client 1.2.3.4 user@example.com site.example.ru подключён"
	out := sanitizeStr(in)
	for _, leak := range []string{"1.2.3.4", "user@example.com", "site.example.ru"} {
		if strings.Contains(out, leak) {
			t.Errorf("в обезличенной строке остался %q: %s", leak, out)
		}
	}
	for _, want := range []string{"<ip>", "<email>", "<domain>"} {
		if !strings.Contains(out, want) {
			t.Errorf("нет метки %s в %s", want, out)
		}
	}
}

func TestSanitizeReportDropsLogsAndHosts(t *testing.T) {
	rep := map[string]any{
		"domain":        "panel.example.ru",
		"xray_log_tail": "accepted tcp:1.2.3.4:443",
		"nodes": []map[string]any{
			{"id": "n1", "name": "Example-A", "host": "45.67.89.10", "health": "ok"},
			{"id": "n2", "name": "Example-B", "host": "45.67.89.11", "health": "down"},
		},
		"cert_expiry": "notAfter=Mar 1 00:00:00 2027 GMT",
	}
	sanitizeReport(rep)
	if _, ok := rep["xray_log_tail"]; ok {
		t.Error("xray_log_tail не удалён (содержит IP клиентов и домены)")
	}
	if _, ok := rep["domain"]; ok {
		t.Error("домен мастера остался в отчёте")
	}
	nodes := rep["nodes"].([]map[string]any)
	for i, n := range nodes {
		if _, ok := n["host"]; ok {
			t.Errorf("host ноды %d остался в отчёте", i)
		}
		if want := "node-" + string(rune('1'+i)); n["name"] != want {
			t.Errorf("имя ноды не обезличено: %v, want %s", n["name"], want)
		}
	}
}

func TestFixRejectsUnknownCheckID(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "doc.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	a := New(Deps{Store: st})
	w := httptest.NewRecorder()
	a.Fix(w, httptest.NewRequest(http.MethodPost, "/api/doctor/fix", strings.NewReader(`{"id":"nope"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400 (%s)", w.Code, w.Body.String())
	}
}
func TestDoctorSSHReport(t *testing.T) {
	report := map[string]any{"ufw_status": "[ 1] 22/tcp ALLOW IN 2001:db8::1 # XKIT:ssh-private", "doctor_checks": []Check{{ID: "ssh_fallback", Fixable: true, Key: "private", Stamp: "private"}}}
	sanitizeReport(report)
	if _, ok := report["ufw_status"]; ok {
		t.Error("raw ACL in shared report")
	}
	if c := report["doctor_checks"].([]Check)[0]; c.Fixable || c.Key != "" {
		t.Error("shared SSH offer")
	}
}
