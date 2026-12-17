package clientsapi

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestPeriodQuotaManualPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	const email = "a@xkit.local"
	if err := s.UpsertClient(store.Client{Email: email, UUID: "u", SubID: "s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	poll := func(up, down int64, complete bool) {
		t.Helper()
		cs, err := s.EnabledClients()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ApplyClientTraffic(cs[0], up, down, true, complete); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int64) {
		t.Helper()
		c, err := s.GetClient(email)
		if err != nil || c.UsedBytes != want {
			t.Errorf("client=%+v want quota %d err=%v", c, want, err)
		}
	}
	poll(10, 20, true)
	check(30)
	cs, err := s.EnabledClients()
	if err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: s, Exec: func(q string, args ...any) error { _, err := s.DB().Exec(q, args...); return err }, XrayAvailable: func() bool { return false }})
	w := httptest.NewRecorder()
	a.RenewClient(w, httptest.NewRequest("POST", "/api/clients/renew", strings.NewReader(`{"email":"a@xkit.local","reset_used":true}`)))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	check(0)
	if err := s.ApplyClientTraffic(cs[0], 10, 20, true, true); err != nil {
		t.Fatal(err)
	}
	check(0)
	s.Close()
	s, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	poll(13, 0, false)
	check(0)
	poll(14, 26, true)
	check(0)
	poll(18, 32, true)
	check(10)
	poll(1, 2, true)
	check(13)
	if got := s.AllTrafficPeriods("client")[email].Today; got != 53 {
		t.Errorf("hourly=%d want 53", got)
	}
}
