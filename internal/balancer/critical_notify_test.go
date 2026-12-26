package balancer

import (
	"context"
	"testing"
	"time"
)

func TestLegacyIncidentRecoveryInSentSecond(t *testing.T) {
	for _, tc := range []struct{ kind, failure, recovery string }{
		{"xray_error", "xray_restart", "xray_watch"},
		{"backup_error", "backup", "backup"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			st := testStore(t)
			second := time.Now().Unix()
			if _, err := st.DB().Exec(`INSERT INTO events(ts,kind,severity,message) VALUES(?,?,'error','test')`, second, tc.failure); err != nil {
				t.Fatal(err)
			}
			if _, err := st.DB().Exec(`INSERT INTO node_notifications(node_key,kind,ref,sent_at) VALUES('master',?,'active',?)`, tc.kind, second); err != nil {
				t.Fatal(err)
			}
			sent := 0
			check := func(want int) {
				t.Helper()
				c := NewController(st, nil) // restart without an in-memory cooldown
				c.NotifyAdmin = func(context.Context, string) error { sent++; return nil }
				c.enforce(t.Context())
				if sent != want {
					t.Fatalf("sent %d, want %d", sent, want)
				}
			}
			check(0)
			if _, err := st.DB().Exec(`INSERT INTO events(ts,kind,severity,message) VALUES(?,?,'ok','test'),(?,?,'error','test')`, second, tc.recovery, second, tc.failure); err != nil {
				t.Fatal(err)
			}
			check(1)
			check(1)
		})
	}
}

func TestMasterIncidentRecoveryBetweenEnforces(t *testing.T) {
	for _, tc := range []struct{ kind, failure, recovery string }{
		{"xray_error", "xray_restart", "xray_watch"},
		{"backup_error", "backup", "backup"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			st := testStore(t)
			second := time.Now().Unix()
			add := func(kind, severity string) {
				t.Helper()
				if _, err := st.DB().Exec(`INSERT INTO events(ts,kind,severity,message) VALUES(?,?,?,'test')`, second, kind, severity); err != nil {
					t.Fatal(err)
				}
			}
			sent := 0
			notify := func(context.Context, string) error { sent++; return nil }
			c := NewController(st, nil)
			c.NotifyAdmin = notify
			expire := func() {
				c.lastNotify[tc.kind] = time.Now().Add(-time.Duration(st.BalancerSettings().NotifyCooldownMin) * time.Minute)
			}
			check := func(want int) {
				t.Helper()
				c.enforce(t.Context())
				if sent != want {
					t.Fatalf("sent %d, want %d", sent, want)
				}
			}
			add(tc.recovery, "ok")
			add(tc.failure, "error")
			check(1)
			expire()
			add(tc.failure, "error")
			check(1)
			add(tc.recovery, "ok")
			add(tc.failure, "error")
			check(2)
			add(tc.recovery, "ok")
			add(tc.failure, "error")
			check(2) // new incident, still on cooldown
			expire()
			check(3)
			c = NewController(st, nil)
			c.NotifyAdmin = notify
			add(tc.failure, "error")
			check(3)
			add(tc.recovery, "ok")
			add(tc.failure, "error")
			c = NewController(st, nil)
			c.NotifyAdmin = notify
			check(4)
			expire()
			check(4)
		})
	}
}
