package store

import (
	"testing"
	"time"
)

func TestAssignmentBatchDNSBinding(t *testing.T) {
	st := currentTestStore(t)
	ctx := t.Context()
	const id = "node-de-1"
	if _, err := st.DB().Exec(`UPDATE nodes SET host='de.example',port=443,tunnel='ws-tls' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	const key = "node_path_v1:" + id
	if err := st.SetSetting(key, `{"Mode":"auto","Active":"ipv4","Host":"de.example","Transport":"ws-tls","Port":443}`); err != nil {
		t.Fatal(err)
	}
	paths, err := st.AssignmentPaths(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	change := AssignmentChange{Assignment: Assignment{Email: "client", Country: "NL", NodeID: id, RuleTag: "c:client:NL", Status: "sticky"}, ClientCountry: "NL", PreviousNode: "node-nl-1"}
	commit := func(lease *AssignmentLease) error {
		change.Lease = lease
		return st.SetAssignmentBatch(ctx, []AssignmentChange{change})
	}
	now := time.Now()
	revoked := paths[id].Lease(now.Add(time.Minute))
	revoked.Revoke()
	for _, lease := range []*AssignmentLease{nil, {}, paths[id].Lease(now), revoked, paths[id].Lease(now.Add(600 * time.Second))} {
		if err := commit(lease); err == nil {
			t.Fatalf("invalid lease committed: %+v", lease)
		}
	}
	proof := paths[id].Lease(now.Add(30 * time.Second))
	if _, err := st.DB().Exec(`UPDATE nodes SET ssh_port=2222 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if err := commit(proof); err == nil {
		t.Fatal("proof followed another SSH endpoint")
	}
	if got, err := st.GetAssignment("client", "NL"); err != nil || got == nil || got.NodeID != "node-nl-1" {
		t.Fatal("stale decision persisted", got, err)
	}
	if err := st.SetSetting(key, `{"Mode":"legacy"}`); err != nil {
		t.Fatal(err)
	}
	if err := commit(proof); err == nil {
		t.Fatal("explicit proof silently became legacy")
	}
	if err := commit(nil); err != nil {
		t.Fatal("legacy assignment blocked", err)
	}
}
