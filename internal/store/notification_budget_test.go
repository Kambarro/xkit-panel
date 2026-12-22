package store

import (
	"strings"
	"testing"
)

func TestNodeWarningDashboard(t *testing.T) {
	st, err := Open(t.TempDir() + "/notify.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.SetSetting("bal_node_alert_pct", "95"); err != nil {
		t.Fatal(err)
	}
	n := Node{ID: "id", Host: "example.invalid", Enabled: true}
	if err = st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	if _, err = st.SetNodeWarning(t.Context(), n.ID, 90); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		nodes, err := st.AllNodesFull()
		if err != nil || len(nodes) != 1 {
			t.Fatal(err)
		}
		b := nodes[0].Billing
		if b.WarningPct != want || b.DefaultWarningPct != 95 || b.WarningLevel() != st.GetNodeBilling(n.ID).WarningLevel() {
			t.Fatalf("dashboard warning %d/%d, expected %d/95", b.WarningPct, b.DefaultWarningPct, want)
		}
	}
	check(90)
	if err = st.SetSetting("node_budget_pending:"+n.ID, "outage"); err != nil {
		t.Fatal(err)
	}
	if err = st.DeleteNodeRows(t.Context(), n.ID); err != nil {
		t.Fatal(err)
	}
	if err = st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	check(0)
	if st.GetSetting("node_budget_pending:"+n.ID, "") != "" {
		t.Fatal("new node inherited a pending billing transition")
	}
}

func TestNodeWarningBulkDelete(t *testing.T) {
	st := openTestStore(t)
	for _, id := range []string{"a", "b"} {
		if err := st.UpsertNode(Node{ID: id}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.SetNodeWarning(t.Context(), id, 90); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.DB().Exec(`CREATE TEMP TRIGGER fail_warning AFTER DELETE ON settings
		WHEN OLD.key='node_warning_pct:b' BEGIN SELECT RAISE(FAIL, 'warning delete failed'); END`); err != nil {
		t.Fatal(err)
	}
	n, err := st.BulkDeleteNodes([]string{"missing", "a", "a", "b"})
	if n != 1 || err == nil || !strings.Contains(err.Error(), "warning delete failed") {
		t.Fatalf("expected one deletion then an error, got %d, %v", n, err)
	}
	if b, err := st.ReadNodeBilling(t.Context(), "b"); err != nil || b.WarningPct != 90 {
		t.Fatalf("failed deletion did not roll back: warning=%d, err=%v", b.WarningPct, err)
	}
	if err := st.UpsertNode(Node{ID: "a"}); err != nil {
		t.Fatal(err)
	}
	if b, err := st.ReadNodeBilling(t.Context(), "a"); err != nil || b.WarningPct != 0 {
		t.Fatalf("reused ID: warning=%d, err=%v", b.WarningPct, err)
	}
}
