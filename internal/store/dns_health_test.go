package store

import (
	"path/filepath"
	"testing"
)

func TestDNSHealthSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	ctx := t.Context()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if st != nil {
			st.Close()
		}
	}()
	if err = st.UpsertNode(Node{ID: "fixture", Host: "node.example", Enabled: true, Health: HealthUnverified}); err != nil {
		t.Fatal(err)
	}
	// A missing receipt must roll back the event, not create a duplicate next round.
	if _, err = st.DB().Exec(`CREATE TRIGGER reject_notice BEFORE INSERT ON node_notifications BEGIN SELECT RAISE(FAIL,'busy'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err = st.DNSHealthIncident(ctx, "warning"); err == nil {
		t.Fatal("write failure ignored")
	}
	var count int
	if err = st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='dns_health'`).Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if _, err = st.DB().Exec(`DROP TRIGGER reject_notice`); err != nil {
		t.Fatal(err)
	}
	incident := func(message string) string {
		t.Helper()
		ref, err := st.DNSHealthIncident(ctx, message)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	previous := incident("warning")
	if previous == "" || incident("") != "" {
		t.Fatal("invalid episode transition")
	}
	next := incident("warning")
	if next == "" || previous == next {
		t.Fatal("episode reused")
	}
	if err = st.MarkDNSHealthSent(ctx, previous); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := st.AllNodesFull()
	if err != nil || len(nodes) != 1 || nodes[0].Health != HealthUnverified || nodes[0].HealthFails != 0 {
		t.Fatal("lost quarantine after reopen", err)
	}
	if incident("warning") != next {
		t.Fatal("late acknowledgement applied to another incident")
	}
	if err = st.MarkDNSHealthSent(ctx, next); err != nil || incident("warning") != "" {
		t.Fatal("receipt not honored", err)
	}
	if err = st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='dns_health'`).Scan(&count); err != nil || count != 3 {
		t.Fatal(count, err)
	}
}
