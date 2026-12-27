package bot

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestCountryRollbackKeepsLaterAdminChoice(t *testing.T) {
	b, _ := setupMenu(t)
	s := b.store
	if _, err := s.DB().Exec(`UPDATE clients SET country='NL',country_code=5`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CountryCode("DE"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(store.Node{ID: "de", Country: "DE", Host: "de.test", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var changed int64
	b.SetCountryChange(func(_ context.Context, email, country string) error {
		if err := s.DB().QueryRow(`SELECT country_changed_at FROM clients WHERE email=? AND country='any'`, email).Scan(&changed); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			for _, next := range []string{"DE", "any"} {
				if _, err := s.ChangeClientCountry(email, next, 0, "admin"); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("admin blocked by pending assignment")
		}
		// Force the same second even if the test crossed a clock boundary.
		if _, err := s.DB().Exec(`UPDATE clients SET updated_at=?,country_changed_at=? WHERE email=?`, changed, changed, email); err != nil {
			t.Fatal(err)
		}
		return context.DeadlineExceeded
	})
	b.clientCountrySet(t.Context(), 555, "any")
	cl, err := s.GetClient("client@example.org")
	if err != nil || cl == nil || cl.Country != "any" || cl.CountryCode != 0 || changed == 0 {
		t.Fatalf("admin's any overwritten: %+v, %v", cl, err)
	}
	if strings.Contains(b.lastText, "Возвращена") || strings.Contains(b.lastText, "✅") {
		t.Fatal(b.lastText)
	}
	if _, err := s.ChangeClientCountry(cl.Email, "DE", 10, "subscription"); !errors.Is(err, store.ErrCountryRateLimit) {
		t.Fatalf("lost cooldown: %v", err)
	}
}
