package clientsapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Продление ДОБАВЛЯЕТ дни к текущему сроку, а не считает от сегодня.
func TestRenewClientAddsToCurrentExpiry(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cur := time.Now().AddDate(0, 0, 100).Unix()
	if err := st.UpsertClient(store.Client{Email: "a@xkit.local", UUID: "u1", SubID: "s1", Enabled: true, Expiry: cur, QuotaBytes: 5 << 30}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false },
		Exec: func(q string, args ...any) error { _, err := st.DB().Exec(q, args...); return err }})
	w := httptest.NewRecorder()
	a.RenewClient(w, httptest.NewRequest(http.MethodPost, "/api/clients/renew", strings.NewReader(`{"email":"a@xkit.local","expiry_days":30}`)))
	if w.Code != 200 {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var got int64
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='a@xkit.local'`).Scan(&got)
	want := time.Unix(cur, 0).AddDate(0, 0, 30).Unix()
	if got != want {
		t.Fatalf("expiry=%d, want %d (добавление к текущему сроку)", got, want)
	}
	// квота не передана — должна остаться прежней
	var q int64
	st.DB().QueryRow(`SELECT quota_bytes FROM clients WHERE email='a@xkit.local'`).Scan(&q)
	if q != 5<<30 {
		t.Fatalf("quota=%d, want 5GiB (не должна сбрасываться без quota_gb)", q)
	}
}

// Точная дата и «бессрочно».
func TestRenewClientDateAndNoExpiry(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertClient(store.Client{Email: "b@xkit.local", UUID: "u2", SubID: "s2", Enabled: true, Expiry: 123}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false },
		Exec: func(q string, args ...any) error { _, err := st.DB().Exec(q, args...); return err }})

	w := httptest.NewRecorder()
	a.RenewClient(w, httptest.NewRequest(http.MethodPost, "/api/clients/renew", strings.NewReader(`{"email":"b@xkit.local","expiry_date":"2030-01-15"}`)))
	if w.Code != 200 {
		t.Fatalf("date: code=%d body=%s", w.Code, w.Body.String())
	}
	var got int64
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='b@xkit.local'`).Scan(&got)
	if time.Unix(got, 0).Format("2006-01-02") != "2030-01-15" {
		t.Fatalf("expiry=%s, want 2030-01-15", time.Unix(got, 0).Format("2006-01-02"))
	}

	w = httptest.NewRecorder()
	a.RenewClient(w, httptest.NewRequest(http.MethodPost, "/api/clients/renew", strings.NewReader(`{"email":"b@xkit.local","no_expiry":true}`)))
	if w.Code != 200 {
		t.Fatalf("no_expiry: code=%d body=%s", w.Code, w.Body.String())
	}
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='b@xkit.local'`).Scan(&got)
	if got != 0 {
		t.Fatalf("expiry=%d, want 0 (бессрочно)", got)
	}
}

// Комментарий: сохранение и лимит длины.
func TestSetClientNote(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertClient(store.Client{Email: "c@xkit.local", UUID: "u3", SubID: "s3", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false },
		Exec: func(q string, args ...any) error { _, err := st.DB().Exec(q, args...); return err }})

	w := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]string{"email": "c@xkit.local", "note": "  платит до марта  "})
	a.SetNote(w, httptest.NewRequest(http.MethodPost, "/api/clients/note", strings.NewReader(string(body))))
	if w.Code != 200 {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var note string
	st.DB().QueryRow(`SELECT note FROM clients WHERE email='c@xkit.local'`).Scan(&note)
	if note != "платит до марта" {
		t.Fatalf("note=%q", note)
	}

	w = httptest.NewRecorder()
	body, _ = json.Marshal(map[string]string{"email": "c@xkit.local", "note": strings.Repeat("x", 501)})
	a.SetNote(w, httptest.NewRequest(http.MethodPost, "/api/clients/note", strings.NewReader(string(body))))
	if w.Code != 400 {
		t.Fatalf("длинный note: code=%d, want 400", w.Code)
	}
}
// days_left УСТАНАВЛИВАЕТ остаток от сегодня (а не добавляет к текущему сроку).
func TestRenewClientDaysLeft(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertClient(store.Client{Email: "d@xkit.local", UUID: "u4", SubID: "s4", Enabled: true, Expiry: time.Now().AddDate(0, 0, 100).Unix()}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false },
		Exec: func(q string, args ...any) error { _, err := st.DB().Exec(q, args...); return err }})
	w := httptest.NewRecorder()
	a.RenewClient(w, httptest.NewRequest(http.MethodPost, "/api/clients/renew", strings.NewReader(`{"email":"d@xkit.local","days_left":45}`)))
	if w.Code != 200 {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var got int64
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='d@xkit.local'`).Scan(&got)
	want := time.Now().AddDate(0, 0, 45).Unix()
	if diff := got - want; diff > 86400 || diff < -86400 {
		t.Fatalf("expiry=%d, want ~%d (сегодня+45)", got, want)
	}
}
