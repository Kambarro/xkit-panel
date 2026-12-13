package store

import (
	"fmt"
	"testing"
)

func TestCurrentClientsByNodeRejectsClientReadFailure(t *testing.T) {
	s := countFixtureStore(t)
	if _, err := s.DB().Exec(`ALTER TABLE clients RENAME COLUMN uuid TO broken_uuid`); err != nil {
		t.Fatal(err)
	}
	if counts, err := s.CurrentClientsByNode(); err == nil {
		t.Fatalf("client read failure became a successful empty/partial map: %v", counts)
	}
}

func TestCurrentClientsByNodeRejectsTimestampReadFailure(t *testing.T) {
	s := countFixtureStore(t)
	if _, err := s.DB().Exec(`ALTER TABLE assignments RENAME COLUMN updated_at TO broken_updated_at`); err != nil {
		t.Fatal(err)
	}
	if counts, err := s.CurrentClientsByNode(); err == nil {
		t.Fatalf("timestamp read failure became a successful map: %v", counts)
	}
}

func TestCurrentClientsByNodeAnyHidesOldOtherNodeAssignments(t *testing.T) {
	s := countFixtureStore(t)
	for i := 1; i <= 13; i++ {
		email := fmt.Sprintf("u%d@count.test", i)
		oldNode := "node-de-1"
		if i > 10 {
			oldNode = "node-nl-1"
		}
		if _, err := s.DB().Exec(`UPDATE assignments SET node_id=?,updated_at=1000 WHERE email=? AND country='NL'`, oldNode, email); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{`UPDATE clients SET country='any'`, `UPDATE assignments SET updated_at=2000 WHERE country='any'`, `UPDATE assignments SET country='' WHERE email='u1@count.test' AND country='NL'`} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := s.AssignmentsByAllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw["node-nl-1"]) != 14 || len(raw["node-de-1"]) != 12 {
		t.Fatalf("fixture did not reproduce 14+12 historical counts: %+v", raw)
	}
	got, err := s.CurrentClientsByNode()
	if err != nil {
		t.Fatal(err)
	}
	if got["node-nl-1"] != 11 || got["node-de-1"] != 2 {
		t.Fatalf("other-node historical assignments were counted as current: %v", got)
	}
	all, err := s.AllAssignments()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 26 {
		t.Fatalf("history changed: %d rows", len(all))
	}
}
