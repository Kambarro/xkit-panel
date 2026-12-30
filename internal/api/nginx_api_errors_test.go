package api

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

const nginxTestPrefix = "/1234567890abcdef"
const nginxTestDomain = "proxy.example.com"

// DEV.8: the TG fixture abbreviates the second HTML stub and predates 129m.
func nginxLegacy() string {
	conf := strings.ReplaceAll(realInstallNginxConf, "/abc123def456", nginxTestPrefix)
	_, stub, _ := strings.Cut(conf, "return 200 '")
	stub, _, _ = strings.Cut(stub, "';")
	conf = strings.Replace(conf, "<!doctype html>...{nested braces}...", stub, 1)
	return strings.ReplaceAll(conf, "        proxy_pass http://127.0.0.1:8080/", "        client_max_body_size 129m;\n        proxy_pass http://127.0.0.1:8080/")
}

func nginxInstall(t *testing.T) string {
	t.Helper()
	// An API-only migration preserves the legacy socket declaration.
	conf := strings.Replace(renderTLSVhost(t, ""), "127.0.0.1:8081 bind;", "127.0.0.1:8081;", 1)
	return strings.Replace(conf, "    listen 127.0.0.1:8443 ssl;\n", "    listen 127.0.0.1:8443 ssl;\n    listen 8443 ssl;\n", 1)
}

const nginxWebroot = `    # ACME challenge для renew (certbot --webroot): должен отдаваться до try_files
    location /.well-known/acme-challenge/ { root /var/www/xkit-acme; default_type text/plain; }
`

func nginxPreWebroot(s string) string {
	s = strings.ReplaceAll(s, "        client_max_body_size 129m;\n", "")
	return strings.Replace(s, nginxWebroot, "", 1)
}

func TestNginxAPIInstallerParity(t *testing.T) {
	for _, variant := range []func(string) string{
		func(s string) string { return s },
		func(s string) string { return strings.ReplaceAll(s, "        client_max_body_size 129m;\n", "") },
		nginxPreWebroot,
		func(s string) string {
			return insertTGWebBlock(strings.ReplaceAll(strings.ReplaceAll(s, "/var/www/camo;", "/var/www/camo-custom;"), "/etc/letsencrypt/live/"+nginxTestDomain, "/etc/xkit-panel/tls"), "tg_123")
		},
	} {
		old, want := variant(nginxLegacy()), variant(nginxInstall(t))
		got, err := splitNginxAPI(old, nginxTestPrefix, nginxTestDomain)
		if err != nil || got != want || strings.Count(got, "proxy_intercept_errors off;") != 2 {
			t.Fatalf("migration differs from install: %v", err)
		}
		if again, err := splitNginxAPI(got, nginxTestPrefix, nginxTestDomain); err != nil || again != got {
			t.Fatalf("not idempotent: %v", err)
		}
	}
}

func TestNginxAPIRejectCustom(t *testing.T) {
	old := nginxLegacy()
	for name, conf := range map[string]string{
		"custom": old + "# custom\n", "duplicate": old + old,
		"old custom":      nginxPreWebroot(old) + "# custom\n",
		"no ACME only":    strings.Replace(old, nginxWebroot, "", 1),
		"one limit":       strings.Replace(nginxPreWebroot(old), "        proxy_pass", "        client_max_body_size 129m;\n        proxy_pass", 1),
		"other port":      strings.Replace(old, "8081;", "8090;", 1),
		"wrong secret":    strings.ReplaceAll(old, nginxTestPrefix, "/0000000000000000"),
		"no secret":       strings.Replace(old, nginxTestPrefix, "/$SECRET", 1),
		"partial":         strings.Replace(old, nginxUpdating, nginxUpdating+strings.ReplaceAll(nginxAPI, "/$SECRET", nginxTestPrefix), 1),
		"custom TG":       strings.Replace(insertTGWebBlock(old, "abcdef"), "65s;", "66s;", 1),
		"custom after":    strings.Replace(nginxInstall(t), "/sub/", "/custom/", 1),
		"different roots": strings.Replace(old, "/var/www/camo;", "/var/www/camo-custom;", 1),
		"moved":           strings.Replace(old, "127.0.0.1:8080", "127.0.0.1:8082", 1),
	} {
		if _, err := splitNginxAPI(conf, nginxTestPrefix, nginxTestDomain); err == nil || strings.Contains(err.Error(), nginxTestPrefix) {
			t.Errorf("%s: missing safe warning: %v", name, err)
		}
	}
}

func TestNginxAPITransaction(t *testing.T) {
	old, want := nginxLegacy(), nginxInstall(t)
	for _, tc := range []struct {
		name     string
		fail     int
		commands []string
	}{
		{"ok", 0, []string{"nginx -t", "nginx -t", "systemctl reload nginx"}},
		{"invalid baseline", 1, []string{"nginx -t"}},
		{"invalid candidate", 2, []string{"nginx -t", "nginx -t", "nginx -t"}},
		{"reload", 3, []string{"nginx -t", "nginx -t", "systemctl reload nginx", "nginx -t", "systemctl reload nginx"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xkit-panel.conf")
			if err := os.WriteFile(path, []byte(old), 0640); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0640); err != nil {
				t.Fatal(err)
			}
			var calls []string
			run := func(args ...string) error {
				calls = append(calls, strings.Join(args, " "))
				exp := old
				if len(calls) > 1 && len(calls) <= 3 && (tc.fail == 0 || len(calls) <= tc.fail) {
					exp = want
					backup, err := os.ReadFile(path + ".pre-api.bak")
					st, se := os.Stat(path + ".pre-api.bak")
					if err != nil || se != nil || string(backup) != old || st.Mode().Perm() != 0600 {
						t.Fatal("no private original backup")
					}
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != exp {
					t.Fatalf("unexpected config at %v", calls)
				}
				if len(calls) == tc.fail {
					return errors.New("test failure")
				}
				return nil
			}
			err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, run)
			if (err == nil) != (tc.fail == 0) || !slices.Equal(calls, tc.commands) {
				t.Fatalf("calls %v: %v", calls, err)
			}
			exp := old
			if tc.fail == 0 {
				exp = want
				if err = migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, run); err != nil || len(calls) != 3 {
					t.Fatal("repeat changed config", err)
				}
			}
			st, err := os.Stat(path)
			got, e := os.ReadFile(path)
			if err != nil || e != nil || st.Mode().Perm() != 0640 || string(got) != exp {
				t.Fatal("incorrect final config or permissions")
			}
		})
	}
}

func TestNginxAPIRestartAfterWrite(t *testing.T) {
	old, next := nginxLegacy(), nginxInstall(t)
	for _, tc := range []struct {
		name, interrupt string
		fail            int
		commands        []string
	}{
		{"before validation", "nginx", 0, []string{"nginx -t", "systemctl reload nginx"}},
		{"before reload", "systemctl", 0, []string{"nginx -t", "systemctl reload nginx"}},
		{"bad candidate", "nginx", 1, []string{"nginx -t", "nginx -t", "systemctl reload nginx"}},
		{"reload failed", "systemctl", 2, []string{"nginx -t", "systemctl reload nginx", "nginx -t", "systemctl reload nginx"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xkit-panel.conf")
			if err := os.WriteFile(path, []byte(old), 0600); err != nil {
				t.Fatal(err)
			}
			// Interrupt the real transaction after rename, leaving its files intact.
			func() {
				defer func() {
					if recover() != "crash" {
						t.Fatal("did not reach candidate validation")
					}
				}()
				_ = migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(args ...string) error {
					if data, _, _ := panelNginxFile(path); data == next && args[0] == tc.interrupt {
						panic("crash")
					}
					return nil
				})
			}()
			backup := path + ".pre-api.bak"
			before, err := os.Stat(backup)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(backup, backup+".away"); err != nil {
				t.Fatal(err)
			}
			if err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(...string) error {
				t.Fatal("ran without rollback backup")
				return nil
			}); err == nil {
				t.Fatal("pending migration mistaken for fresh install")
			}
			if err := os.Rename(backup+".away", backup); err != nil {
				t.Fatal(err)
			}
			var calls []string
			run := func(args ...string) error {
				calls = append(calls, strings.Join(args, " "))
				if len(calls) == tc.fail {
					return errors.New("test failure")
				}
				return nil
			}
			err = migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, run)
			if !slices.Equal(calls, tc.commands) || (err != nil) != (tc.fail != 0) {
				t.Fatalf("restart calls=%v err=%v", calls, err)
			}
			if tc.fail != 0 {
				if data, mode, e := panelNginxFile(path); e != nil || mode != 0600 || data != old {
					t.Fatal("original not restored")
				}
				if err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, run); err != nil {
					t.Fatal(err)
				}
			}
			if data, _, e := panelNginxFile(path); e != nil || data != next {
				t.Fatal("migration incomplete")
			}
			n := len(calls)
			if err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, run); err != nil || len(calls) != n {
				t.Fatalf("completed migration ran again: %v %v", calls, err)
			}
			after, err := os.Stat(backup)
			data, mode, e := panelNginxFile(backup)
			if err != nil || !os.SameFile(before, after) || e != nil || mode != 0600 || data != old {
				t.Fatal("original backup replaced")
			}
		})
	}
}

func TestNginxAPIRestartDuringRollback(t *testing.T) {
	for _, origin := range []string{"normal", "legacy-no-marker"} {
		t.Run(origin, func(t *testing.T) { testNginxRollbackRestart(t, origin == "legacy-no-marker") })
	}
}

func testNginxRollbackRestart(t *testing.T, legacy bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xkit-panel.conf")
	old, next := nginxLegacy(), nginxInstall(t)
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if legacy {
		// A predecessor wrote the candidate and a valid backup, but no state file.
		if err := os.Rename(path, path+".pre-api.bak"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(next), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// The candidate may be live even though its reload reported failure.
	func() {
		defer func() {
			if recover() != "crash" {
				t.Fatal("did not reach rollback reload")
			}
		}()
		_ = migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(args ...string) error {
			if args[0] == "systemctl" {
				if data, _, _ := panelNginxFile(path); data == old {
					panic("crash")
				}
				return errors.New("reload failed")
			}
			return nil
		})
	}()

	invalid := errors.New("invalid candidate")
	var calls []string
	err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		data, _, err := panelNginxFile(path)
		if data == next && args[0] == "nginx" {
			return invalid
		}
		if err != nil || data != old {
			t.Fatalf("expected original config at %v: %v", calls, err)
		}
		return nil
	})
	if !errors.Is(err, invalid) || !slices.Equal(calls, []string{"nginx -t", "nginx -t", "nginx -t", "systemctl reload nginx"}) {
		t.Fatalf("restart calls=%v err=%v", calls, err)
	}
}

func TestNginxAPIResumeRequiresMatchingBackup(t *testing.T) {
	old, next := nginxLegacy(), nginxInstall(t)
	for _, tc := range []struct {
		name, config, backup string
		wantErr              bool
		calls                int
	}{
		{"fresh install", next, "", false, 0},
		{"legacy interrupted", next, old, false, 2},
		{"custom after crash", next + "# custom\n", old, true, 0},
		{"foreign backup", next, old + "# custom\n", true, 0},
		{"already migrated backup", next, next, true, 0},
		{"different managed site", next, insertTGWebBlock(old, "test01"), true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xkit-panel.conf")
			if err := os.WriteFile(path, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.backup != "" {
				if err := os.WriteFile(path+".pre-api.bak", []byte(tc.backup), 0600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(...string) error { calls++; return nil })
			data, _, e := panelNginxFile(path)
			if (err != nil) != tc.wantErr || calls != tc.calls || e != nil || data != tc.config {
				t.Fatalf("calls=%d err=%v read=%v", calls, err, e)
			}
		})
	}
}

func TestNginxAPIPreserveForeignBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xkit-panel.conf")
	backup := path + ".pre-api.bak"
	old := nginxLegacy()
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(...string) error {
		calls++
		if calls == 1 {
			return os.WriteFile(backup, []byte("custom"), 0600)
		}
		return nil
	})
	got, _, _ := panelNginxFile(path)
	prev, _, _ := panelNginxFile(backup)
	if err == nil || calls != 1 || got != old || prev != "custom" {
		t.Fatalf("failed to protect existing backup: calls=%d err=%v", calls, err)
	}
}

func TestNginxAPIHealthAndRecovery(t *testing.T) {
	dir := t.TempDir()
	db, path := filepath.Join(dir, "panel.db"), filepath.Join(dir, "xkit-panel.conf")
	t.Setenv("XKIT_DB", db)
	if err := os.WriteFile(path, []byte(nginxLegacy()), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Server{version: "2.0.1-dev.9", apiPrefix: nginxTestPrefix, domain: nginxTestDomain}
	health := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case health <- struct{}{}:
		default:
		}
		w.Write([]byte(`{"panel":"ok","version":"2.0.1-dev.9"}`))
	}))
	defer srv.Close()
	s.SetHealthURL(srv.URL)
	s.version = "wrong"
	if err := s.migrateNginxAfterHealth(path, func(...string) error { t.Error("command before health"); return nil }, 0); err == nil {
		t.Fatal("wrong version accepted")
	}
	if _, err := os.Stat(db + ".restore.lock"); !os.IsNotExist(err) {
		t.Fatal("touched lock before health")
	}
	s.version = "2.0.1-dev.9"
	select {
	case <-health:
	default:
	}
	release, err := panelupdate.AcquireJob(db)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	run := func(...string) error {
		if unlock, e := panelupdate.AcquireJob(db); !errors.Is(e, syscall.EWOULDBLOCK) {
			if e == nil {
				unlock()
			}
			return errors.New("outside restore lock")
		}
		return nil
	}
	go func() { done <- s.migrateNginxAfterHealth(path, run, time.Second) }()
	select {
	case <-health:
	case <-time.After(time.Second):
		release()
		t.Fatal("did not check health")
	}
	select {
	case err := <-done:
		release()
		t.Fatalf("did not wait for recovery: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	got, e := os.ReadFile(path)
	if e != nil || string(got) != nginxLegacy() {
		t.Error("recovery config overwritten")
	}
	// Recovery can restore a different snapshot before releasing its descriptor.
	// Only resume a transaction for which a previous panel recorded intent.
	next := insertTGWebBlock(nginxInstall(t), "test01")
	pending := fmt.Sprintf("pending %o %x\n", 0600, sha256.Sum256([]byte(next)))
	if e := os.WriteFile(path+".api-state", []byte(pending), 0600); e != nil {
		t.Fatal(e)
	}
	withTG := insertTGWebBlock(nginxLegacy(), "test01")
	if err := os.WriteFile(path, []byte(withTG), 0600); err != nil {
		t.Error(err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, e := os.ReadFile(path); e != nil || string(got) != insertTGWebBlock(nginxInstall(t), "test01") {
		t.Fatal("lost concurrent TG change")
	}
}

func TestNginxAPIProtectConcurrentEdits(t *testing.T) {
	for _, step := range []int{1, 2, 3, 5} {
		path := filepath.Join(t.TempDir(), "xkit-panel.conf")
		old := nginxLegacy()
		other := strings.Replace(old, "proxy_read_timeout 300s;", "proxy_read_timeout 301s;", 1)
		if err := os.WriteFile(path, []byte(old), 0600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(...string) error {
			calls++
			if calls == step {
				if err := os.WriteFile(path, []byte(other), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if calls == 3 {
				return errors.New("reload failed")
			}
			return nil
		})
		got, e := os.ReadFile(path)
		if e != nil || string(got) != other || calls != step || err == nil || !strings.Contains(err.Error(), "проверьте") {
			t.Errorf("step %d: calls %d, err=%v", step, calls, err)
		}
	}
}
