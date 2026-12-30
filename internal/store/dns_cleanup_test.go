package store

import (
	"path/filepath"
	"testing"
)

func TestDNSDeleteReceipts(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	keys := []string{exitDNSNode, exitDNSAWG, exitDNSDecision}
	for _, id := range []string{"abc", "abc_1"} {
		if err := s.UpsertNode(Node{ID: id, Name: id, Host: "example.invalid"}); err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if err := s.SetSetting(key+id, "fixture"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.DeleteNodeRows(t.Context(), "abc"); err == nil {
		t.Fatal("deleted a node with an unresolved decision")
	}
	for _, key := range keys {
		if s.GetSetting(key+"abc", "") != "fixture" {
			t.Fatalf("lost %s during refusal", key)
		}
	}
	if _, err := s.db.Exec(`DELETE FROM settings WHERE key=?`, exitDNSDecision+"abc"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNodeRows(t.Context(), "abc"); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if s.GetSetting(key+"abc", "") != "" || s.GetSetting(key+"abc_1", "") != "fixture" {
			t.Errorf("wrong cleanup %s", key)
		}
	}
}
