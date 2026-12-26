package main

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/store"
	"os"
	"path/filepath"
	"testing"
)

func TestCLIBackupUnlock(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "panel.db")
	s, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m := backup.NewManager(s, d, p)
	s.SetSetting("expert_mode", "1")
	for _, encrypted := range []bool{false, true} {
		if encrypted {
			if err := backup.Configure(m, s, map[string]string{"backup_encrypt": "1", "password": t.Name(), "repeat": t.Name()}); err != nil {
				t.Fatal(err)
			}
		}
		path, e := m.Create(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		n := 0
		src, fd, e := openRescueArchive(path, func() ([]byte, error) {
			n++
			if n == 1 {
				return []byte("wrong"), nil
			}
			return []byte(t.Name()), nil
		})
		if e != nil {
			t.Fatal(e)
		}
		if encrypted {
			if n != 2 || fd == nil {
				t.Fatal("wrong password retry missing")
			}
			if _, e = os.Stat(src); e != nil {
				t.Fatal(e)
			}
			fd.Close()
		} else if n != 0 || fd != nil || src != path {
			t.Fatal("unprotected archive demanded a password")
		}
	}
}
