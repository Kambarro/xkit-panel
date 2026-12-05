package authapi

// Тесты контракта смены пароля: минимальная длина, проверка текущего пароля,
// путь «первый вход» (must_change), запрет повторного пароля.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func newAPI(t *testing.T, mustChange bool, hash string) (*API, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.DB().Exec(`INSERT INTO admins(username,pass_hash,must_change) VALUES('admin',?,?)`, hash, boolToInt(mustChange)); err != nil {
		t.Fatalf("admin insert: %v", err)
	}
	changed := ""
	a := New(Deps{
		Store:          st,
		AuthUser:       func(r *http.Request) string { return "admin" },
		AuthMustChange: func(string) bool { return mustChange },
		AuthChange:     func(u, p string) error { changed = p; return nil },
		VerifyPassword: func(plain, h string) bool { return plain == h },
	})
	_ = changed
	return a, st
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestChangePasswordValidation(t *testing.T) {
	a, _ := newAPI(t, false, "oldpass")
	cases := []struct {
		name string
		body string
		want int
	}{
		{"короткий пароль", `{"current":"oldpass","new":"short"}`, http.StatusBadRequest},
		{"неверный текущий", `{"current":"wrong","new":"newpassword"}`, http.StatusForbidden},
		{"новый равен текущему", `{"current":"oldpass","new":"oldpass"}`, http.StatusBadRequest},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		a.ChangePassword(w, httptest.NewRequest(http.MethodPost, "/api/password", strings.NewReader(c.body)))
		if w.Code != c.want {
			t.Errorf("%s: status=%d, want %d (%s)", c.name, w.Code, c.want, w.Body.String())
		}
	}
}

func TestChangePasswordOKMarksChanged(t *testing.T) {
	a, st := newAPI(t, false, "oldpass")
	w := httptest.NewRecorder()
	a.ChangePassword(w, httptest.NewRequest(http.MethodPost, "/api/password", strings.NewReader(`{"current":"oldpass","new":"newpassword"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if got := st.GetSetting("pass_changed", ""); got != "1" {
		t.Fatalf("pass_changed=%q, want 1", got)
	}
}

func TestChangePasswordFirstLoginSkipsCurrent(t *testing.T) {
	// первый вход: сессия уже аутентифицирована одноразовым паролем
	a, _ := newAPI(t, true, "onetime")
	w := httptest.NewRecorder()
	a.ChangePassword(w, httptest.NewRequest(http.MethodPost, "/api/password", strings.NewReader(`{"first":true,"new":"newpassword"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("first login: status=%d body=%s", w.Code, w.Body.String())
	}
}