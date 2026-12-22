package panelupdate

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Run the installed fixture as a process: a matching build label alone must
// not authorize a snapshot of another executable at the configured path.
func TestSiteBaselineFromMain(t *testing.T) {
	for _, tc := range []string{"direct", "older", "dev", "no-mark", "wrong-exe", "damaged", "unsafe", "missing-recovery", "unsafe-config"} {
		t.Run(tc, func(t *testing.T) {
			h := newWorkerHarness(t)
			dir := filepath.Join(filepath.Dir(h.cfg.DB), "stable-baseline")
			st, err := store.Open(h.cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if tc != "no-mark" {
				if err := recordCheckpoint(st, "2.1.0", "2.1.0"); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "older" || tc == "damaged" || tc == "unsafe" {
				h.spec.Dir = dir
				h.spec.ConfigFiles = h.cfg.Files
				h.spec.Build = h.current()
				if err := CreateSnapshot(h.spec); err != nil {
					t.Fatal(err)
				}
				if tc == "damaged" {
					if err := os.WriteFile(filepath.Join(dir, "xkit-panel"), []byte("broken"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if tc == "unsafe" {
					if err := os.Chmod(filepath.Join(dir, "manifest.json"), 0664); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc == "missing-recovery" {
				if err := os.WriteFile(filepath.Join(h.cfg.Root, "installed.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "unsafe-config" {
				name := filepath.Join(filepath.Dir(h.cfg.DB), "local.conf")
				if err := os.WriteFile(name, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(name, 0664); err != nil {
					t.Fatal(err)
				}
				h.cfg.Files = []string{name}
			}
			src := nativeFixture(t, "site")
			if tc == "dev" {
				src = nativeFixture(t, "dev")
			}
			if err := BackupBinary(src, h.cfg.Bin); err != nil {
				t.Fatal(err)
			}
			exe := h.cfg.Bin
			if tc == "wrong-exe" {
				exe = src
				if err := BackupBinary(nativeFixture(t, "old"), h.cfg.Bin); err != nil {
					t.Fatal(err)
				}
			}
			run := func() error {
				b, err := json.Marshal(h.cfg)
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(exe, "--site-check")
				cmd.Stdin = bytes.NewReader(b)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Logf("%s", out)
				}
				return err
			}
			marker := filepath.Join(dir, "manifest.json")
			before, _ := os.Stat(marker)
			if tc != "direct" && tc != "older" {
				if run() == nil {
					t.Fatal("unsafe snapshot accepted")
				}
				if before == nil {
					if _, err := os.Lstat(dir); !os.IsNotExist(err) {
						t.Fatal("snapshot published on refusal")
					}
				} else if after, err := os.Stat(marker); err != nil || !os.SameFile(before, after) {
					t.Fatal("unexpected replacement")
				}
				return
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			got, err := VerifySnapshot(dir)
			if err != nil || got.Build != h.current() {
				t.Fatal("not a verified MAIN snapshot", err)
			}
			if tc == "older" {
				prev, err := filepath.Glob(dir + ".previous-*")
				if err != nil || len(prev) != 1 {
					t.Fatal("previous MAIN not preserved")
				}
				if _, err := VerifySnapshot(prev[0]); err != nil {
					t.Fatal(err)
				}
			}
			first, err := os.Stat(marker)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.SetSetting("after-baseline", "new"); err != nil {
				t.Fatal(err)
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if last, err := os.Stat(marker); err != nil || !os.SameFile(first, last) {
				t.Fatal("healthy baseline replaced")
			}
		})
	}
}
