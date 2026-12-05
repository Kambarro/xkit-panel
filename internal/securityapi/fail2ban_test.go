package securityapi

// Тесты контракта fail2ban без реального исполнения: валидация IP (защита от
// инъекции в shell), обязательность node, 404 на неизвестную ноду.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func newAPI(t *testing.T) *API {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "sec.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return New(Deps{Store: st})
}

func TestUnbanRejectsInjectionAndEmptyIP(t *testing.T) {
	a := newAPI(t)
	for _, ip := range []string{"", "1.2.3.4; rm -rf /", "$(id)", "1.2.3.4\nfoo", "abc"} {
		w := httptest.NewRecorder()
		body := `{"ip":"` + strings.ReplaceAll(ip, `"`, `\"`) + `"}`
		a.Fail2banUnban(w, httptest.NewRequest(http.MethodPost, "/api/fail2ban/unban", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("ip=%q: status=%d, want 400", ip, w.Code)
		}
	}
}

func TestSetupNodeRequiresNode(t *testing.T) {
	a := newAPI(t)
	w := httptest.NewRecorder()
	a.Fail2banSetupNode(w, httptest.NewRequest(http.MethodPost, "/api/fail2ban/setup", strings.NewReader(`{}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", w.Code)
	}
}

func TestStatusUnknownNodeIs404(t *testing.T) {
	a := newAPI(t)
	w := httptest.NewRecorder()
	a.Fail2banStatus(w, httptest.NewRequest(http.MethodGet, "/api/fail2ban?node=nope", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", w.Code)
	}
}

func TestSetupScriptIsIdempotentAndEscalates(t *testing.T) {
	s := F2bSetupScript()
	for _, want := range []string{"command -v fail2ban-client", "jail.local", "systemctl restart fail2ban", "F2B_OK"} {
		if !strings.Contains(s, want) {
			t.Errorf("в скрипте установки нет %q", want)
		}
	}
	for _, want := range []string{"maxretry = 5", "bantime.increment = true", "bantime.maxtime = -1"} {
		if !strings.Contains(s, want) {
			t.Errorf("в конфиге jail нет %q (эскалация 5→5м→1ч→навсегда)", want)
		}
	}
}
