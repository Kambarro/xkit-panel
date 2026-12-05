package store

import (
	"path/filepath"
	"testing"
	"time"
)

// TestSetAdsBlockCAS — атомарная conditional-запись уровня ads-block для
// публичного API: CAS по ads_block=cur + per-client cooldown (ads_changed_at),
// predicate sub_id+enabled. Защита от stale/переработанного аккаунта и
// anti-alternating-level rebuild без country_changed_at.
func TestSetAdsBlockCAS(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertClient(Client{
		Email: "cas@xkit.local", UUID: "11111111-1111-4111-8111-111111111111",
		SubID: "subcas", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1.首次 смена 0→1: ads_changed_at=0 → applied.
	applied, err := st.SetAdsBlockCAS("cas@xkit.local", "subcas", 0, 1, 10)
	if err != nil || !applied {
		t.Fatalf("first change: applied=%v err=%v", applied, err)
	}
	if got := st.AdsBlock("cas@xkit.local"); got != 1 {
		t.Fatalf("level=%d want 1", got)
	}
	var changedAt int64
	st.DB().QueryRow(`SELECT ads_changed_at FROM clients WHERE email='cas@xkit.local'`).Scan(&changedAt)
	if changedAt == 0 {
		t.Fatal("ads_changed_at not stamped")
	}

	// 2. stale: cur=0 больше не актуален (теперь 1) → applied=false.
	applied, _ = st.SetAdsBlockCAS("cas@xkit.local", "subcas", 0, 2, 10)
	if applied {
		t.Fatal("stale cur=0 must not apply (actual ads_block=1)")
	}
	if got := st.AdsBlock("cas@xkit.local"); got != 1 {
		t.Fatalf("stale CAS changed level to %d", got)
	}

	// 3. cooldown активен (ads_changed_at=now): cur=1, want 2 → applied=false.
	applied, _ = st.SetAdsBlockCAS("cas@xkit.local", "subcas", 1, 2, 10)
	if applied {
		t.Fatal("cooldown must block immediate second change")
	}
	if got := st.AdsBlock("cas@xkit.local"); got != 1 {
		t.Fatalf("cooldown-blocked CAS changed level to %d", got)
	}

	// 4. после истечения cooldown (ads_changed_at в прошлом) → applied=true.
	st.DB().Exec(`UPDATE clients SET ads_changed_at=? WHERE email='cas@xkit.local'`, time.Now().Unix()-11)
	applied, _ = st.SetAdsBlockCAS("cas@xkit.local", "subcas", 1, 2, 10)
	if !applied {
		t.Fatal("change after cooldown must apply")
	}
	if got := st.AdsBlock("cas@xkit.local"); got != 2 {
		t.Fatalf("level=%d want 2", got)
	}

	// 5. wrong subID → applied=false (переработанный аккаунт не мутирует).
	applied, _ = st.SetAdsBlockCAS("cas@xkit.local", "other-sub", 2, 0, 10)
	if applied {
		t.Fatal("wrong subID must not apply")
	}
	if got := st.AdsBlock("cas@xkit.local"); got != 2 {
		t.Fatalf("wrong-subID CAS changed level to %d", got)
	}

	// 6. disabled account → applied=false.
	st.DB().Exec(`UPDATE clients SET enabled=0 WHERE email='cas@xkit.local'`)
	applied, _ = st.SetAdsBlockCAS("cas@xkit.local", "subcas", 2, 0, 10)
	if applied {
		t.Fatal("disabled account must not apply")
	}
}
