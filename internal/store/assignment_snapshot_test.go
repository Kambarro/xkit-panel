package store

import "testing"

func TestBalancerSettingsSnapshot(t *testing.T) {
	st := countFixtureStore(t)
	want := BalancerSettings{QualityGap: 8, QualityConfirmations: 3, QualityWindowHours: 12, LoadThreshold: 0.91, FailsToDown: 6, ProbeSec: 12, ReevalSec: 29, EnforceSec: 50, ProbeTimeoutSec: 6, IPWindowSec: 45, NotifyCooldownMin: 7, AlertPct: 77, NodeAlertPct: 92, DefaultCapacity: 18, SelectByQuality: true}
	if err := st.SetBalancerSettings(want); err != nil {
		t.Fatal(err)
	}
	if got, err := st.BalancerSettingsChecked(); err != nil || got != want {
		t.Fatalf("settings=%+v want=%+v error=%v", got, want, err)
	}
}

func TestAdsBlockLevelsChecked(t *testing.T) {
	st := countFixtureStore(t)
	if err := st.SetAdsBlock("u1@count.test", 2); err != nil {
		t.Fatal(err)
	}
	levels, err := st.AdsBlockLevels()
	if err != nil || levels["u1@count.test"] != 2 || levels["u2@count.test"] != 0 {
		t.Fatalf("levels=%v err=%v", levels, err)
	}
	if _, err := st.DB().Exec(`ALTER TABLE clients RENAME COLUMN ads_block TO broken`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AdsBlockLevels(); err == nil {
		t.Fatal("database failure must not disable filtering")
	}
}

func TestAssignmentOrderMatchesCurrentBase(t *testing.T) {
	st := countFixtureStore(t)
	if _, err := st.DB().Exec(`UPDATE assignments SET updated_at=3000 WHERE country='any'`); err != nil {
		t.Fatal(err)
	}
	rows, err := st.AllAssignments()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 26 {
		t.Fatalf("rows=%d", len(rows))
	}
	if rows[0].Country != "any" {
		t.Fatalf("freshest fallback route must be first: %+v", rows[0])
	}
}
