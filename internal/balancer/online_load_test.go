package balancer

import (
	"context"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func TestOnlineLoadsNoReservation(t *testing.T) {
	st := testStore(t)
	if _, err := st.DB().Exec(`UPDATE nodes SET capacity=1 WHERE id='node-de-1'`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second", "never", "disabled"} {
		if err := st.UpsertClient(store.Client{Email: id, SubID: id, UUID: id, Country: "any", Enabled: id != "disabled"}); err != nil {
			t.Fatal(err)
		}
		if err := st.SetAssignment(store.Assignment{Email: id, Country: "", NodeID: "node-de-1", Status: StatusSticky, RuleTag: "c:" + id + ":"}); err != nil {
			t.Fatal(err)
		}
	}
	online := map[string]bool{"first": true, "second": true, "disabled": true, "unknown": true}
	loads, err := OnlineLoads(st, online)
	if err != nil {
		t.Fatal(err)
	}
	if got := loads["node-de-1"]; got.Clients != 2 || got.Load != 2 {
		t.Fatalf("unclipped online load: %+v", got)
	}
	if got := loads["node-de-2"]; got.Clients != 0 || got.NodeID != "node-de-2" {
		t.Fatalf("empty node: %+v", got)
	}
	if _, err := OnlineLoads(st, nil); err == nil {
		t.Fatal("unknown snapshot treated as empty")
	}
	loads, err = OnlineLoads(st, map[string]bool{})
	if err != nil || loads["node-de-1"].Clients != 0 {
		t.Fatalf("offline still booked: %v %v", loads, err)
	}
	if _, err := st.DB().Exec(`ALTER TABLE assignments RENAME COLUMN updated_at TO broken`); err != nil {
		t.Fatal(err)
	}
	if _, err := OnlineLoads(st, online); err == nil {
		t.Fatal("broken assignment data treated as empty")
	}
}

func TestSnapshotLoadsDoesNotMultiplyVariant(t *testing.T) {
	nodes := []store.Node{{ID: "main"}, {ID: "other"}}
	cur := []store.CurrentAssignment{{Email: "a", NodeID: "main", Enabled: true}, {Email: "a", NodeID: "other", Enabled: true, Variant: true}}
	got := SnapshotLoads(nodes, cur, map[string]bool{"a": true}, 10)
	if got["main"].Load != 0.1 || got["other"].Clients != 0 {
		t.Fatalf("additional saved route counted as a second online user: %+v", got)
	}
}

func TestOnlineLoadsNoInventedCapacity(t *testing.T) {
	st := testStore(t)
	if _, err := st.DB().Exec(`ALTER TABLE settings RENAME COLUMN value TO broken`); err != nil {
		t.Fatal(err)
	}
	if loads, err := OnlineLoads(st, map[string]bool{}); err == nil {
		t.Fatalf("broken capacity read: %+v", loads)
	}
}

func TestReadOnlineMissingService(t *testing.T) {
	for _, xr := range []*xray.Client{nil, {}} {
		if seen, err := ReadOnline(context.Background(), xr); err == nil || seen != nil {
			t.Fatalf("missing stats are unknown: %v %v", seen, err)
		}
	}
}
