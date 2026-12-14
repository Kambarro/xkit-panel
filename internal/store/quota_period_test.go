package store

import "testing"

func TestPeriodQuotaCommittedRenewalSurvivesCursorError(t *testing.T) {
	s := trafficTestStore(t)
	const email = "c@test"
	if err := s.UpsertClient(Client{Email: email, UUID: "u", SubID: "s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`CREATE TRIGGER broken_cursor BEFORE UPDATE OF up ON quota_period BEGIN SELECT RAISE(FAIL,'cursor unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	err := s.RenewClientQuota(email, 1234, 100, func(string) (int64, int64, bool) { return 10, 20, true })
	if err != nil {
		t.Fatalf("reported failure after renewal committed: %v", err)
	}
	var pending bool
	var expiry int64
	if err := s.DB().QueryRow(`SELECT up IS NULL AND down IS NULL,expiry FROM quota_period JOIN clients USING(email)`).Scan(&pending, &expiry); err != nil || !pending || expiry != 1234 {
		t.Fatalf("pending=%v expiry=%d err=%v", pending, expiry, err)
	}
}

func TestPeriodQuotaNewerResetWins(t *testing.T) {
	s := trafficTestStore(t)
	const email = "c@test"
	if err := s.UpsertClient(Client{Email: email, UUID: "u", SubID: "s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	err := s.RenewClientQuota(email, 42, 100, func(string) (int64, int64, bool) {
		// The first renewal's RPC returns after a second, otherwise identical renewal.
		if err := s.RenewClientQuota(email, 42, 100, func(string) (int64, int64, bool) { return 14, 26, true }); err != nil {
			t.Fatal(err)
		}
		return 10, 20, true
	})
	if err != nil {
		t.Fatal(err)
	}
	cs, err := s.EnabledClients()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyClientTraffic(cs[0], 14, 26, true, true); err != nil {
		t.Fatal(err)
	}
	c, err := s.GetClient(email)
	if err != nil || c.UsedBytes != 0 {
		t.Fatalf("client=%+v err=%v", c, err)
	}
}
