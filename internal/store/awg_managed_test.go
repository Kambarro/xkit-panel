package store

import (
	"database/sql"
	"errors"
	"testing"
)

func TestManagedAWGUserRequiresActiveUnambiguousPeer(t *testing.T) {
	s := openTestStore(t)
	cfg, err := s.GetAWGServer()
	if err != nil || cfg.Managed {
		t.Fatalf("new database must keep managed AWG opt-in: %v", err)
	}
	cfg.Managed = true
	if err := s.SaveAWGServer(*cfg); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetAWGServer(); err != nil || !got.Managed {
		t.Fatalf("managed mode was not persisted: %v", err)
	}

	const email = "awg-fixture@example.invalid"
	const address = "10.8.1.2/32"
	if err := s.UpsertClient(Client{Email: email, UUID: "07002bf7-1489-4bf1-87ea-55138d27bcf4", SubID: "awg-fixture", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAWGPeer(AWGPeer{Email: email, Address: address, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.DB().Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	assert := func(want string) {
		t.Helper()
		got, err := s.ManagedAWGUser(t.Context(), address)
		if want == "" {
			if got != "" || !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("resolved inactive or ambiguous peer: user=%q err=%v", got, err)
			}
			return
		}
		if got != want || err != nil {
			t.Fatalf("lookup got user=%q err=%v, want %q", got, err, want)
		}
	}

	assert(email)
	exec("UPDATE clients SET enabled=0 WHERE email=?", email)
	assert("")
	exec("UPDATE clients SET enabled=1, expiry=1 WHERE email=?", email)
	assert("")
	exec("UPDATE clients SET expiry=0, quota_bytes=10, used_bytes=10 WHERE email=?", email)
	assert("")
	exec("UPDATE clients SET used_bytes=9 WHERE email=?", email)
	assert(email)
	exec("UPDATE awg_peers SET enabled=0 WHERE email=?", email)
	assert("")
	exec("UPDATE awg_peers SET enabled=1 WHERE email=?", email)
	if err := s.UpsertAWGPeer(AWGPeer{Email: "other-peer@example.invalid", Address: address, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	assert("")
}
