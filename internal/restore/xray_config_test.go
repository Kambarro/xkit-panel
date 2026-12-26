package restore

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveXrayBeforeStop(t *testing.T) {
	for _, tc := range []struct {
		name, settings string
		reject         bool
	}{
		{"cascade", `{"servers":[{"address":"127.0.0.1","port":1080}]}`, false},
		{"ambiguous", `{"servers":[{"address":"127.0.0.1","port":1080},{"address":"127.0.0.1","port":1081}]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			dep, s, _ := makeDeps(t, d)
			seedPanelDB(t, dep.DBPath, "CURRENT", "session", 0)
			db := filepath.Join(d, "old.db")
			seedPanelDB(t, db, "OLD", "", 2)
			data, err := os.ReadFile(db)
			if err != nil {
				t.Fatal(err)
			}
			lay := LayoutOf(dep.DBPath, dep.DataDir)
			archive := filepath.Join(d, "old.tar.gz")
			buildArchive(t, archive, map[string][]byte{lay.DB: data, lay.Manifest: []byte("version: test\n"), lay.Restore: []byte("doc\n"), lay.Tunnel: []byte("TUNNEL_UUID=fixture\n"), lay.Xray: []byte(`{"outbounds":[{"tag":"node-test","protocol":"socks","settings":` + tc.settings + `}]}`)})
			dep.Services = archiveRunner{s}
			dep.XrayBinary = os.Getenv("XKIT_XRAY_BIN")
			err = Apply(archive, dep)
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "node-test") || len(s.Stopped) > 0 || sessionCount(t, dep.DBPath) != 1 {
					t.Fatalf("unexpected restore: err=%v stopped=%d", err, len(s.Stopped))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := os.ReadFile(dep.XrayConfigPath)
			if err != nil || bytes.Contains(cfg, []byte(`"servers"`)) || !bytes.Contains(cfg, []byte(`1080`)) || clientCount(t, dep.DBPath) != 2 {
				t.Fatal("legacy cascade not migrated or users lost")
			}
		})
	}
}

type archiveRunner struct{ *FakeServiceRunner }

func (archiveRunner) Verify(string, bool, bool) error { return nil }
