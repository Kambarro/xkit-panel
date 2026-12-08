package clientsapi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// AUDIT-1 (Blocker): CreateClient без precheck перезаписывал UUID/subID
// существующего клиента через UpsertClient ON CONFLICT(email) DO UPDATE.
func TestCreateClientRejectsDuplicateEmail(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	original := store.Client{
		Email: "alice@xkit.local", UUID: "11111111-1111-4111-8111-111111111111",
		SubID: "originalsub", Enabled: true,
	}
	if err := st.UpsertClient(original); err != nil {
		t.Fatal(err)
	}

	a := NewDeps(Deps{
		Store:           st,
		XrayAvailable:   func() bool { return false },
		NewUUID:         func() string { return "22222222-2222-4222-8222-222222222222" },
	})

	w := httptest.NewRecorder()
	a.CreateClient(w, httptest.NewRequest(http.MethodPost, "/api/clients",
		strings.NewReader(`{"email":"alice@xkit.local"}`)))

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict, got %d body=%s", w.Code, w.Body.String())
	}

	// оригинал не тронут
	got, _ := st.GetClient(original.Email)
	if got == nil {
		t.Fatal("original client was deleted")
	}
	if got.UUID != original.UUID {
		t.Fatalf("UUID overwritten: old=%s new=%s", original.UUID, got.UUID)
	}
	if got.SubID != original.SubID {
		t.Fatalf("subID overwritten: old=%s new=%s", original.SubID, got.SubID)
	}
}

func TestCreateClientSucceedsForNewEmail(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	a := NewDeps(Deps{
		Store:         st,
		XrayAvailable: func() bool { return false },
		NewUUID:       func() string { return "33333333-3333-4333-8333-333333333333" },
	})

	w := httptest.NewRecorder()
	a.CreateClient(w, httptest.NewRequest(http.MethodPost, "/api/clients",
		strings.NewReader(`{"email":"newuser@xkit.local"}`)))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	got, _ := st.GetClient("newuser@xkit.local")
	if got == nil {
		t.Fatal("client not created")
	}
}

// Диапазоны кастомного ввода: срок 0–3650 дней, устройств 0–100.
func TestCreateClientRangeValidation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false }})
	for _, body := range []string{
		`{"email":"r1","expiry_days":9999}`,
		`{"email":"r2","expiry_days":-5}`,
		`{"email":"r3","hwid_limit":101}`,
		`{"email":"r4","hwid_limit":-1}`,
	} {
		w := httptest.NewRecorder()
		a.CreateClient(w, httptest.NewRequest(http.MethodPost, "/api/clients", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body=%s: got %d, want 400", body, w.Code)
		}
	}
}

// Комментарий при создании клиента (необязательное поле).
func TestCreateClientWithNote(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false },
		NewUUID: func() string { return "33333333-3333-4333-8333-333333333333" }})

	w := httptest.NewRecorder()
	a.CreateClient(w, httptest.NewRequest(http.MethodPost, "/api/clients",
		strings.NewReader(`{"email":"noted","note":"  платит до марта  "}`)))
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var note string
	st.DB().QueryRow(`SELECT note FROM clients WHERE email='noted@xkit.local'`).Scan(&note)
	if note != "платит до марта" {
		t.Fatalf("note=%q", note)
	}

	w = httptest.NewRecorder()
	long := strings.Repeat("x", 501)
	a.CreateClient(w, httptest.NewRequest(http.MethodPost, "/api/clients",
		strings.NewReader(`{"email":"noted2","note":"`+long+`"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("длинный note: code=%d, want 400", w.Code)
	}
}

// "any" разрешён при наличии нод: балансировщик выберет лучшую из всех.
func TestCreateClientCountryAny(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "nl-1", Country: "NL", Host: "nl.example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false },
		NewUUID: func() string { return "44444444-4444-4444-8444-444444444444" }})
	for _, body := range []string{`{"email":"anyuser","country":"any"}`, `{"email":"anyuser2"}`} {
		w := httptest.NewRecorder()
		a.CreateClient(w, httptest.NewRequest(http.MethodPost, "/api/clients", strings.NewReader(body)))
		if w.Code != http.StatusOK && w.Code != http.StatusCreated {
			t.Fatalf("body=%s: code=%d resp=%s", body, w.Code, w.Body.String())
		}
	}
	var country string
	st.DB().QueryRow(`SELECT country FROM clients WHERE name='anyuser'`).Scan(&country)
	if country != "any" {
		t.Fatalf("country=%q, want any", country)
	}
}
