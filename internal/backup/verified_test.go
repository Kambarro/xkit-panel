package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture7(t *testing.T) *Manager {
	t.Helper()
	d := t.TempDir()
	p := filepath.Join(d, "panel.db")
	s, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return NewManager(s, filepath.Join(d, "copies"), p)
}
func TestPublishedReceipt(t *testing.T) {
	m := fixture7(t)
	path, e := m.Create(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if len(m.List()) != 1 || m.List()[0]["verified"] != true {
		t.Fatal("no verified backup receipt")
	}
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if m.List()[0]["verified"] == true {
		t.Fatal("bad file still considered verified")
	}
	if err := os.Symlink(path, filepath.Join(m.dir, "xkit-panel-backup-alias.tar.gz")); err != nil {
		t.Fatal(err)
	}
	if len(m.List()) != 1 {
		t.Fatal("symlink listed")
	}
}
func TestValidationFailureKeepsLast(t *testing.T) {
	m := fixture7(t)
	path, e := m.Create(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	m.SetVerifier(func(string) error { return os.ErrInvalid })
	m.SetTGSend(func(context.Context, string) error { t.Fatal("bad archive sent"); return nil })
	if _, e = m.Create(context.Background()); e == nil {
		t.Fatal("published invalid backup")
	}
	if len(m.List()) != 1 || m.List()[0]["name"] != filepath.Base(path) {
		t.Fatal("lost previous copy")
	}
	m.store.SetSetting("backup_keep_days", "0")
	m.store.SetSetting("backup_keep_min", "0")
	if e = os.WriteFile(filepath.Join(m.dir, "xkit-panel-backup-new.tar.gz"), []byte("incomplete"), 0600); e != nil {
		t.Fatal(e)
	}
	m.retention()
	if _, e = os.Stat(path); e != nil {
		t.Fatal("last good copy deleted")
	}
}
func TestSealedPayloadAndRotation(t *testing.T) {
	m := fixture7(t)
	s := m.store
	s.SetSetting("expert_mode", "1")
	var first string
	for _, pw := range []string{t.Name(), t.Name() + "2"} {
		if err := Configure(m, s, map[string]string{"backup_encrypt": "1", "password": pw, "repeat": pw}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(s.GetSetting("backup_protection", ""), pw) {
			t.Fatal("password persisted")
		}
		path, err := m.Create(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = path
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(gz)
		for _, name := range []string{"RESTORE.txt", "backup.encrypted"} {
			h, e := tr.Next()
			if e != nil || h.Name != name {
				t.Fatal("unexpected outer entry")
			}
		}
		if _, err = tr.Next(); err != io.EOF {
			t.Fatal("extra entry")
		}
		gz.Close()
		f.Close()
		if first != path {
			if _, e := Unlock(first, pw); e == nil {
				t.Fatal("rotation changed old archive")
			}
		}
	}
	decrypted, err := Unlock(first, t.Name())
	if err != nil {
		t.Fatal(err)
	}
	decrypted.Close()
	s.SetSetting("backup_protection", "")
	if _, e := m.Create(context.Background()); e == nil || len(m.List()) != 2 {
		t.Fatal("unexpected plaintext fallback")
	}
}
func TestNoImplicitRecipient(t *testing.T) {
	t.Setenv("XKIT_TG_ADMIN", "")
	m := fixture7(t)
	s := m.store
	if err := Configure(m, s, map[string]string{"backup_tg_send": "1", "recipient": ""}); err == nil {
		t.Error("enabled delivery without a destination")
	}
	if err := s.SetSetting("tg_admin", "111"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	m.SetTGSend(func(context.Context, string) error { calls++; return nil })
	if _, err := m.Create(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("sent to unconfirmed legacy destination")
	}
	if err := Configure(m, s, map[string]string{"backup_tg_send": "1", "recipient": "111"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(t.Context()); err != nil || calls != 1 {
		t.Fatal("confirmed delivery", calls, err)
	}
}
func TestBackupProtectionFollowsContent(t *testing.T) {
	m := fixture7(t)
	m.store.SetSetting("expert_mode", "1")
	for _, locked := range []bool{false, true} {
		if locked {
			if err := Configure(m, m.store, map[string]string{"backup_encrypt": "1", "password": t.Name(), "repeat": t.Name()}); err != nil {
				t.Fatal(err)
			}
		}
		path, err := m.Create(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		name := "xkit-panel-backup-renamed.locked.tar.gz"
		if locked {
			name = "xkit-panel-backup-renamed.tar.gz"
		}
		dst := filepath.Join(m.dir, name)
		if err = os.Rename(path, dst); err != nil {
			t.Fatal(err)
		}
		hash, err := FileDigest(dst)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.RecordCheck(name, hash); err != nil {
			t.Fatal(err)
		}
		for _, item := range m.List() {
			if item["name"] == name && item["encrypted"] != locked {
				t.Error("history used the filename instead of the envelope")
			}
		}
	}
}
func TestStaleTelegramDestination(t *testing.T) {
	m := fixture7(t)
	s := m.store
	s.SetSetting("tg_admin", "111")
	if err := Configure(m, s, map[string]string{"backup_tg_send": "1", "recipient": "111"}); err != nil {
		t.Fatal(err)
	}
	s.SetSetting("tg_admin", "222")
	if err := Configure(m, s, map[string]string{"backup_tg_send": "1", "recipient": "111"}); err == nil {
		t.Fatal("stale destination accepted")
	}
	m.SetTGSend(func(context.Context, string) error { t.Fatal("sent to changed recipient"); return nil })
	if _, err := m.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
}
func TestPortableInstructions(t *testing.T) {
	for _, entry := range []string{"Восстановить из резервной копии", "Бэкапы", "--restore", "xkit-panel restore", "backup.encrypted", "пароль", "DNS", "Telegram", "Recovery", "INCY"} {
		if !strings.Contains(restoreDoc, entry) {
			t.Fatalf("RESTORE.txt missing %s", entry)
		}
	}
}
func TestLimitBeforePublication(t *testing.T) {
	m := fixture7(t)
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(m.dir, "private")
	if err := os.WriteFile(tmp, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(tmp, maxArchive+1); err != nil {
		t.Fatal(err)
	}
	if m.publish(tmp, "xkit-panel-backup-test.tar.gz") == nil {
		t.Fatal("archive too big to import was published")
	}
}
