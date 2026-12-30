package balancer

import (
	"strings"
	"testing"
	"testing/synctest"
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

func TestRenewalFirstMonthlyEnforce(t *testing.T) {
	c, _ := accountingFixture(t, 1)
	c.xray = nil
	const email = "c0@test"
	expiry := time.Now().Unix() - 90
	if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=?,autorenew_mode='monthly',used_bytes=42`, expiry); err != nil {
		t.Fatal(err)
	}
	c.RevokeAWGFlows = func(string) { t.Error("revoked renewing client") }
	c.enforce(t.Context())
	cl, err := c.store.GetClient(email)
	if err != nil || cl == nil || !cl.Enabled || cl.Expiry != store.NextRenewTime("monthly", 30, expiry) || cl.UsedBytes != 42 || c.store.GetAutoRenew(email).LastRenewAt <= expiry {
		t.Fatalf("first tick after expiry: client=%+v err=%v", cl, err)
	}
}

func TestRenewalConcurrentEditAtExpiry(t *testing.T) {
	for _, tc := range []struct {
		name, edit string
		wantRenew  bool
	}{
		{"new-period", "autorenew_mode='weekly', autorenew_reset_traffic=0", true},
		{"manual-disable", "enabled=0", false},
		{"cancel", "autorenew_mode='none'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _ := accountingFixture(t, 1)
				c.xray = nil
				const email = "c0@test"
				expiry := time.Now().Unix() - 10
				if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=?,used_bytes=42,autorenew_mode='daily',autorenew_reset_traffic=1`, expiry); err != nil {
					t.Fatal(err)
				}
				unlock, err := c.store.LockClientAccess(t.Context(), email)
				if err != nil {
					t.Fatal(err)
				}
				go c.enforce(t.Context())
				synctest.Wait() // Selected, waiting for the edit to release the client.
				_, err = c.store.DB().Exec(`UPDATE clients SET ` + tc.edit)
				unlock()
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				cl, err := c.store.GetClient(email)
				if tc.wantRenew {
					expiry = store.NextRenewTime("weekly", 1, expiry)
				}
				if err != nil || cl == nil || cl.Enabled != tc.wantRenew || cl.Expiry != expiry || cl.UsedBytes != 42 {
					t.Fatalf("after concurrent edit: %+v err=%v", cl, err)
				}
			})
		})
	}
}

func TestRenewalMonthlyEvents(t *testing.T) {
	c, _ := accountingFixture(t, 1)
	jan := time.Date(2028, 1, 1, 12, 0, 0, 0, time.Local)
	if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=?,last_renew_at=?,autorenew_mode='monthly',autorenew_reset_traffic=1,used_bytes=42`, jan.AddDate(0, 0, 9).Unix(), jan.Unix()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		now                    time.Time
		from, renewedTo, reset string
	}{
		{jan.AddDate(0, 0, 9), "10.01.2028", "10.02.2028", ""},
		{jan.AddDate(0, 1, 1), "", "", "01.02.2028"},
		{jan.AddDate(0, 2, 1), "10.02.2028", "10.03.2028", "02.03.2028"},
	} {
		c.processRenewals(t.Context(), tc.now.Unix())
		c.processRenewals(t.Context(), tc.now.Unix())
		var count int
		var msg string
		if err := c.store.DB().QueryRow(`SELECT COUNT(*),coalesce(max(message),'') FROM events WHERE kind='autorenew'`).Scan(&count, &msg); err != nil || count != 1 ||
			strings.Contains(msg, "автопродлён") != (tc.renewedTo != "") || !strings.Contains(msg, tc.from) || !strings.Contains(msg, tc.renewedTo) ||
			strings.Contains(msg, "сброшен трафик") != (tc.reset != "") || !strings.Contains(msg, tc.reset) {
			t.Errorf("at %s: %d events, %q, err=%v", tc.now, count, msg, err)
		}
		if _, err := c.store.DB().Exec(`DELETE FROM events WHERE kind='autorenew'`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRenewalUnlimitedResetEvent(t *testing.T) {
	c, _ := accountingFixture(t, 1)
	now := time.Now().Unix()
	if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=0,used_bytes=42,autorenew_mode='daily',autorenew_reset_traffic=1,last_renew_at=?`, now-2*86400); err != nil {
		t.Fatal(err)
	}
	c.processRenewals(t.Context(), now)
	c.processRenewals(t.Context(), now)
	var count int
	var message string
	if err := c.store.DB().QueryRow(`SELECT COUNT(*),coalesce(max(message),'') FROM events WHERE kind='autorenew'`).Scan(&count, &message); err != nil || count != 1 || !strings.Contains(message, "сброшен трафик") {
		t.Fatalf("reset must not report a finite expiry: %d %q %v", count, message, err)
	}
}

func TestRenewalEnforceQuotaCutoff(t *testing.T) {
	c, _ := accountingFixture(t, 3)
	c.xray = nil
	expiry := time.Now().Unix() - 1
	if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=?, quota_bytes=42, used_bytes=42,
		autorenew_mode=CASE email WHEN 'c2@test' THEN 'invalid' ELSE 'monthly' END,
		autorenew_reset_traffic=(email!='c1@test')`, expiry); err != nil {
		t.Fatal(err)
	}
	c.enforce(t.Context())
	for _, email := range []string{"c0@test", "c1@test", "c2@test"} {
		cl, err := c.store.GetClient(email)
		if err != nil || cl == nil || cl.Enabled != (email == "c0@test") || (cl.UsedBytes == 0) != cl.Enabled || (cl.Expiry > expiry) != (email != "c2@test") {
			t.Fatalf("%s: client=%+v err=%v", email, cl, err)
		}
	}
}
