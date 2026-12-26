package balancer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestReminderRentAfterDowntime(t *testing.T) {
	st := testStore(t)
	expires := time.Now().Unix() - 10
	now := expires - 36*secPerHour
	if err := st.SaveRental("master", "", 0, expires); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE nodes SET expiry=?,name='A<&' WHERE id='node-de-1'`, expires); err != nil {
		t.Fatal(err)
	}
	c := NewController(st, nil)
	var sent []string
	retry := true
	c.NotifyAdmin = func(_ context.Context, msg string) error {
		if retry {
			retry = false
			return errors.New("unavailable")
		}
		sent = append(sent, msg)
		return nil
	}
	for _, ts := range []int64{now, now, now, expires - 1, expires - 1, expires + 1, expires + 1} {
		c.processNodeExpiryNotifications(t.Context(), ts)
	}
	joined := strings.Join(sent, "|")
	if len(sent) != 6 || strings.Count(joined, "A&lt;&amp;") != 3 || strings.Count(joined, "истекла") != 2 || strings.Contains(joined, "через 3 дня") {
		t.Fatal(sent)
	}
	for range 2 {
		c.enforce(t.Context())
	}
	var count int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='node_expiry'`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	var enabled bool
	if err := st.DB().QueryRow(`SELECT enabled FROM nodes WHERE id='node-de-1'`).Scan(&enabled); err != nil || !enabled {
		t.Fatal("rent must not revoke", err)
	}
}

func TestReminderPoolOnce(t *testing.T) {
	st := testStore(t)
	c := NewController(st, nil)
	n := 0
	notify := func(_ context.Context, s string) error {
		if !strings.Contains(s, "резерв") || strings.Contains(s, "лимит") {
			t.Fatal(s)
		}
		n++
		return nil
	}
	c.NotifyAdmin = notify
	check := func(want int) {
		t.Helper()
		for range 2 {
			c.enforce(t.Context())
		}
		if n != want {
			t.Fatalf("got %d alerts, want %d", n, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := st.DB().Exec(`UPDATE nodes SET health='down'`)
	must(err)
	must(st.SetRoutingMode("solo"))
	check(0)
	must(st.SetRoutingMode("ru-direct"))
	for _, state := range []string{"unknown", "degraded", "alive"} {
		must(st.SetNodeHealth("node-de-1", state, 1))
		check(0)
	}
	must(st.SetNodeHealth("node-de-1", "down", 3))
	_, err = st.DB().Exec(`UPDATE nodes SET traffic_limit_gb=1,billing_threshold=95,traffic_used_bytes=1073741824 WHERE id='node-nl-1'`)
	must(err)
	check(0)
	_, err = st.DB().Exec(`UPDATE nodes SET traffic_used_bytes=0`)
	must(err)
	check(1)
	c = NewController(st, nil)
	c.NotifyAdmin = notify
	check(1)
	must(st.SetNodeHealth("node-de-1", "alive", 0))
	check(1)
	must(st.SetNodeHealth("node-de-1", "down", 3))
	check(2)
}

func TestReminderClientEnforce(t *testing.T) {
	st := testStore(t)
	now := time.Now().Unix()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"expired", "quota", "manual", "unlinked", "upcoming"} {
		must(st.UpsertClient(store.Client{Email: id, Name: "<&" + id, UUID: id, SubID: id, Enabled: id != "manual", QuotaBytes: 1000, UsedBytes: 1000}))
	}
	_, err := st.DB().Exec(`UPDATE clients SET tg_chat_id=CASE email WHEN 'unlinked' THEN 0 WHEN 'quota' THEN 1 WHEN 'expired' THEN 2 WHEN 'upcoming' THEN 3 ELSE 4 END, expiry=CASE email WHEN 'expired' THEN ? WHEN 'upcoming' THEN ? ELSE 0 END,used_bytes=CASE email WHEN 'upcoming' THEN 700 ELSE 1000 END`, now-10, now+36*secPerHour)
	must(err)
	bs := store.DefaultBalancerSettings()
	bs.AlertPct = 70
	must(st.SetBalancerSettings(bs))
	c := NewController(st, nil)
	failed := false
	sent := map[int64][]string{}
	send := func(_ context.Context, id int64, msg string) error {
		if !strings.Contains(msg, "&lt;&amp;") {
			t.Errorf("unescaped: %s", msg)
		}
		if id == 2 && !failed {
			failed = true
			return errors.New("offline")
		}
		sent[id] = append(sent[id], msg)
		return nil
	}
	c.NotifyClient = send
	c.enforce(t.Context())
	c = NewController(st, nil)
	c.NotifyClient = send
	for range 2 {
		c.enforce(t.Context())
	}
	if len(sent) != 3 || len(sent[1]) != 1 || !strings.Contains(sent[1][0], "исчерпана") || len(sent[2]) != 1 || !strings.Contains(sent[2][0], "истёк") || len(sent[3]) != 2 || !strings.Contains(sent[3][0], "истекает") || !strings.Contains(sent[3][1], "70%") {
		t.Fatal(sent)
	}
	must(st.ResetClientUsage("upcoming", nil))
	c.enforce(t.Context())
	_, err = st.DB().Exec(`UPDATE clients SET used_bytes=700 WHERE email='upcoming'`)
	must(err)
	for range 2 {
		c.enforce(t.Context())
	}
	if len(sent[3]) != 3 {
		t.Fatal("quota not rearmed", sent)
	}
}

func TestReminderMasterFailures(t *testing.T) {
	st := testStore(t)
	c := NewController(st, nil)
	var sent []string
	notify := func(_ context.Context, msg string) error { sent = append(sent, msg); return nil }
	c.NotifyAdmin = notify
	add := func(kind, severity string) {
		t.Helper()
		if err := st.AddEvent(kind, severity, "secret diagnostic URL", "{}"); err != nil {
			t.Fatal(err)
		}
	}
	add("backup", "error")
	add("backup", "ok")
	add("storage", "error")
	add("node_down", "error")
	c.enforce(t.Context())
	if len(sent) != 0 {
		t.Fatal(sent)
	}
	add("backup", "error")
	add("xray_restart", "error")
	for range 2 {
		c.enforce(t.Context())
	}
	c = NewController(st, nil)
	c.NotifyAdmin = notify
	add("backup", "error")
	c.enforce(t.Context())
	text := strings.Join(sent, "|")
	if len(sent) != 2 || !strings.Contains(text, "Xray") || !strings.Contains(text, "копи") || strings.Contains(text, "secret") {
		t.Fatal(sent)
	}
	add("xray_watch", "ok")
	c.enforce(t.Context())
	add("xray_watch", "error")
	c.enforce(t.Context())
	if len(sent) != 3 || !strings.Contains(sent[2], "Xray") {
		t.Fatal(sent)
	}
}

func TestReminderRecheckBeforeDelivery(t *testing.T) {
	st := testStore(t)
	now := time.Now().Unix()
	for _, id := range []string{"testuser1", "testuser2"} {
		if err := st.UpsertClient(store.Client{Email: id, UUID: id, SubID: id, Enabled: true, Expiry: now + 23*secPerHour, QuotaBytes: 100, UsedBytes: 99}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.DB().Exec(`UPDATE clients SET tg_chat_id=CASE email WHEN 'testuser1' THEN 1 ELSE 2 END`); err != nil {
		t.Fatal(err)
	}
	c := NewController(st, nil)
	sent := 0
	c.NotifyClient = func(_ context.Context, id int64, _ string) error {
		sent++
		if _, err := st.DB().Exec(`UPDATE clients SET tg_chat_id=0`); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	c.enforce(t.Context())
	if sent != 1 {
		t.Errorf("sent %d after unlink", sent)
	}
}

func TestReminderCriticalCooldown(t *testing.T) {
	st := testStore(t)
	if _, err := st.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
		t.Fatal(err)
	}
	c := NewController(st, nil)
	calls := 0
	c.NotifyAdmin = func(context.Context, string) error {
		calls++
		if calls == 1 {
			return errors.New("offline")
		}
		return nil
	}
	for range 2 {
		c.enforce(t.Context())
	}
	if calls != 1 || st.NodeNotificationSent("master", "vpn_down", "active") {
		t.Fatal("failed delivery marked as sent or no cooldown", calls)
	}
	c.lastNotify["vpn_down"] = time.Now().Add(-time.Duration(st.BalancerSettings().NotifyCooldownMin) * time.Minute)
	for range 2 {
		c.enforce(t.Context())
	}
	if calls != 2 || !st.NodeNotificationSent("master", "vpn_down", "active") {
		t.Fatal("retry did not commit", calls)
	}
}
