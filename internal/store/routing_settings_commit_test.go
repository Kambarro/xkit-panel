package store

import (
	"context"
	"testing"
)

func TestR11CommitFailureDoesNotLeakSettingsOrTransaction(t *testing.T) {
	st := openTestStore(t)
	if err := st.SetRoutingMode("solo"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`CREATE TABLE r11_parent(id INTEGER PRIMARY KEY); CREATE TABLE r11_child(parent INTEGER REFERENCES r11_parent(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER r11_commit_reject AFTER UPDATE ON settings WHEN NEW.key='routing_mode' BEGIN INSERT INTO r11_child(parent) VALUES(123); END;`); err != nil {
		t.Fatal(err)
	}
	mode := "ru-direct"
	if _, err := st.ApplyRoutingSettings(context.Background(), RoutingSettingsPatch{Mode: &mode}); err == nil {
		t.Fatal("expected deferred FK commit failure")
	}
	if got := st.RoutingMode(); got != "solo" {
		t.Errorf("failed commit leaked changed mode %q", got)
	}
	if _, err := st.DB().Exec(`DROP TRIGGER r11_commit_reject`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyRoutingSettings(context.Background(), RoutingSettingsPatch{Mode: &mode}); err != nil {
		t.Fatalf("connection still in failed transaction: %v", err)
	}
}
