package balancer

import (
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRenewalRejectsStaleDecision(t *testing.T) {
	for _, reset := range []bool{false, true} {
		c, _ := accountingFixture(t, 1)
		const email = "c0@test"
		now := time.Now().Unix()
		expiry := now - 3*86400
		if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=?`, expiry); err != nil {
			t.Fatal(err)
		}
		if err := c.store.SetAutoRenew(email, "daily", 1, reset); err != nil {
			t.Fatal(err)
		}
		due, err := c.store.ClientsDueForRenewal(now)
		if err != nil || len(due) != 1 {
			t.Fatalf("due=%v err=%v", due, err)
		}
		// Even a manual reset with unchanged expiry invalidates the decision.
		if err := c.store.RenewClientQuota(email, expiry, 50, nil); err != nil {
			t.Fatal(err)
		}
		_, err = c.store.ApplyDueRenewal(due[0], now, func(string) (int64, int64, bool) {
			t.Fatal("stale decision sampled counters")
			return 0, 0, false
		})
		if err != store.ErrRenewalChanged || c.store.GetAutoRenew(email).LastRenewAt != 0 {
			t.Fatalf("stale renewal accepted: reset=%t err=%v", reset, err)
		}
	}
}

func TestRenewalValidDisableOnce(t *testing.T) {
	for _, cutoff := range []int64{0, time.Now().Unix()} {
		c, _ := accountingFixture(t, 1)
		c.xray = nil
		if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=1,quota_bytes=20,used_bytes=20`); err != nil {
			t.Fatal(err)
		}
		cl, err := c.store.GetClient("c0@test")
		if err != nil || cl == nil {
			t.Fatal(err)
		}
		revoked := 0
		c.RevokeAWGFlows = func(string) { revoked++ }
		c.disableClient(t.Context(), *cl, cutoff)
		c.disableClient(t.Context(), *cl, cutoff)
		got, err := c.store.GetClient(cl.Email)
		if err != nil || got == nil || got.Enabled || revoked != 1 {
			t.Fatalf("cutoff=%d client=%+v revoked=%d err=%v", cutoff, got, revoked, err)
		}
	}
}

func TestRenewalPreservesPaidExpiry(t *testing.T) {
	c, _ := accountingFixture(t, 1)
	now := time.Now().Unix()
	paid := now + 60*86400
	if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=?,last_renew_at=?,autorenew_mode='daily'`, paid, now-2*86400); err != nil {
		t.Fatal(err)
	}
	c.processRenewals(t.Context(), now)
	cl, err := c.store.GetClient("c0@test")
	if err != nil || cl == nil || cl.Expiry != paid {
		t.Fatalf("paid expiry %d lost: %+v err=%v", paid, cl, err)
	}
}

func TestRenewedClientSurvivesStaleDisable(t *testing.T) {
	c, _ := accountingFixture(t, 1)
	c.xray = nil
	now := time.Now().Unix()
	if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=?,quota_bytes=20,used_bytes=30`, now-1); err != nil {
		t.Fatal(err)
	}
	old, err := c.store.ExpiredClients(now)
	if err != nil || len(old) != 1 {
		t.Fatalf("expired: %v %v", old, err)
	}
	if err := c.store.RenewClientQuota(old[0].Email, now+86400, 20, nil); err != nil {
		t.Fatal(err)
	}
	c.RevokeAWGFlows = func(string) { t.Error("revoked renewed client") }
	c.disableClient(t.Context(), old[0], now)
	c.disableClient(t.Context(), old[0], 0)
	cl, err := c.store.GetClient(old[0].Email)
	if err != nil || cl == nil || !cl.Enabled {
		t.Fatalf("renewed client disabled: %+v err=%v", cl, err)
	}
}
