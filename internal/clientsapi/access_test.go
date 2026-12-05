package clientsapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// AUDIT-3a (Critical): RevokeClientAccess при XrayAvailable=false
// пропускал цикл и возвращал nil → DeleteClient удалял строку, права в Xray оставались.
func TestRevokeClientAccessFailClosedWhenXrayUnavailable(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.UpsertClient(store.Client{
		Email: "bob@xkit.local", UUID: "11111111-1111-4111-8111-111111111111",
		SubID: "sub", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(store.Inbound{
		Tag: "vless-live", Protocol: "vless", Port: 4444, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	a := NewDeps(Deps{
		Store:         st,
		XrayAvailable: func() bool { return false },
		UserProto:     func(p string) bool { return p == "vless" },
		Exec: func(q string, args ...any) error {
			_, err := st.DB().Exec(q, args...)
			return err
		},
	})

	err = a.RevokeClientAccess(context.Background(), "bob@xkit.local")
	if err == nil {
		t.Fatal("expected error when xray unavailable with active inbound")
	}

	// клиент должен остаться в БД (fail-closed)
	cl, _ := st.GetClient("bob@xkit.local")
	if cl == nil {
		t.Fatal("client was deleted despite revoke failure")
	}
}

// AUDIT-3a: если нет активных inbound — revoke проходит (assignments + AWG).
func TestRevokeClientAccessSucceedsWhenNoActiveInbounds(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.UpsertClient(store.Client{
		Email: "alice@xkit.local", UUID: "22222222-2222-4222-8222-222222222222",
		SubID: "sub2", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	// нет inbound — revoke не нужен

	a := NewDeps(Deps{
		Store:         st,
		XrayAvailable: func() bool { return false },
		UserProto:     func(p string) bool { return false },
		Exec: func(q string, args ...any) error {
			_, err := st.DB().Exec(q, args...)
			return err
		},
	})

	if err := a.RevokeClientAccess(context.Background(), "alice@xkit.local"); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
}

// AUDIT-3b (Critical): SetClientProtocols при XrayRemoveUser-ошибке возвращал 200.
func TestSetClientProtocolsFailClosedOnRevokeError(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.UpsertClient(store.Client{
		Email: "carol@xkit.local", UUID: "33333333-3333-4333-8333-333333333333",
		SubID: "sub3", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(store.Inbound{
		Tag: "vless-live", Protocol: "vless", Port: 4444, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	// установим исходный набор протоколов
	st.SetClientProtocols("carol@xkit.local", []string{"vless-live"})

	a := NewDeps(Deps{
		Store:         st,
		XrayAvailable: func() bool { return true },
		UserProto:     func(p string) bool { return p == "vless" },
		XrayRemoveUser: func(_ context.Context, _, _ string) error {
			return errors.New("rpc unavailable")
		},
		XrayAddUserProto: func(_ context.Context, _, _, _, _, _ string) error {
			return nil
		},
	})

	w := httptest.NewRecorder()
	a.SetClientProtocols(w, httptest.NewRequest(http.MethodPost, "/api/clients/protocols",
		strings.NewReader(`{"email":"carol@xkit.local","protocols":["other"]}`)))

	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 after failed Xray revoke, got %d body=%s", w.Code, w.Body.String())
	}
	if got := st.ClientProtocols("carol@xkit.local"); len(got) != 1 || got[0] != "vless-live" {
		t.Fatalf("expected protocols rollback to [vless-live], got %v", got)
	}
}

func TestSetClientProtocolsReturnsDatabaseError(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertClient(store.Client{Email: "dbfail@xkit.local", UUID: "55555555-5555-4555-8555-555555555555", SubID: "dbfail", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetClientProtocols("dbfail@xkit.local", []string{"vless-live"})
	if _, err := st.DB().Exec(`CREATE TRIGGER reject_protocol_update BEFORE UPDATE OF protocols ON clients BEGIN SELECT RAISE(FAIL, 'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return true }})
	w := httptest.NewRecorder()
	a.SetClientProtocols(w, httptest.NewRequest(http.MethodPost, "/api/clients/protocols",
		strings.NewReader(`{"email":"dbfail@xkit.local","protocols":["other"]}`)))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on store update failure, got %d body=%s", w.Code, w.Body.String())
	}
	if got := st.ClientProtocols("dbfail@xkit.local"); len(got) != 1 || got[0] != "vless-live" {
		t.Fatalf("protocol set changed despite DB write failure: %v", got)
	}
}

// AUDIT-3b: при Xray недоступен и есть активные inbound — 503, откат.
func TestSetClientProtocolsRollbackWhenXrayUnavailable(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.UpsertClient(store.Client{
		Email: "dave@xkit.local", UUID: "44444444-4444-4444-8444-444444444444",
		SubID: "sub4", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(store.Inbound{
		Tag: "vless-live", Protocol: "vless", Port: 4444, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	st.SetClientProtocols("dave@xkit.local", []string{"vless-live"})

	a := NewDeps(Deps{
		Store:         st,
		XrayAvailable: func() bool { return false },
		UserProto:     func(p string) bool { return p == "vless" },
	})

	w := httptest.NewRecorder()
	a.SetClientProtocols(w, httptest.NewRequest(http.MethodPost, "/api/clients/protocols",
		strings.NewReader(`{"email":"dave@xkit.local","protocols":["other"]}`)))

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d body=%s", w.Code, w.Body.String())
	}

	// протоколы откачены
	eff := st.ClientProtocols("dave@xkit.local")
	if len(eff) != 1 || eff[0] != "vless-live" {
		t.Fatalf("expected rollback to [vless-live], got %v", eff)
	}
}
