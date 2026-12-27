package backupapi

import (
	"context"
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedScheduling(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "panel.db")
	s, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m := backup.NewManager(s, d, p)
	a := New(Deps{Store: s, Mgr: func() *backup.Manager { return m }})
	config := func(fields map[string]string) int {
		b, _ := json.Marshal(fields)
		rec := httptest.NewRecorder()
		a.BackupConfigure(rec, httptest.NewRequest("POST", "/api/backup/settings", strings.NewReader(string(b))))
		return rec.Code
	}
	pass := strings.Repeat("sample-", 3)
	req := map[string]string{"backup_encrypt": "1", "password": pass, "repeat": pass}
	if config(req) == 200 {
		t.Fatal("non-expert encryption accepted or ignored")
	}
	s.SetSetting("expert_mode", "1")
	if config(req) != 200 {
		t.Fatal("activation failed")
	}
	s.SetSetting("expert_mode", "")
	if !m.Settings().Enabled || !m.Settings().TGSend || s.GetSetting("backup_enabled", "") == "1" || s.GetSetting("backup_tg_send", "") == "1" {
		t.Fatal("rollback would send plaintext")
	}
	if _, err = m.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.List()[0]["encrypted"] != true {
		t.Fatal("no protection")
	}
	if config(map[string]string{"backup_keep_days": "7"}) != 200 || s.GetSetting("backup_tg_send", "") == "1" {
		t.Fatal("ordinary edit lost protection")
	}
	if config(map[string]string{"backup_encrypt": "0"}) == 200 {
		t.Fatal("expert guard missing")
	}
	s.SetSetting("expert_mode", "1")
	if config(map[string]string{"backup_encrypt": "0", "confirm": "1"}) != 200 {
		t.Fatal("disable failed")
	}
	if _, err = m.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.List()) != 2 || m.List()[0]["encrypted"] != false || m.List()[1]["encrypted"] != true {
		t.Fatal("non-retroactive toggle failed")
	}
}
