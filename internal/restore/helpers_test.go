package restore

import (
	"archive/tar"
	"compress/gzip"
	"database/sql"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// ---- test helpers: все restore-тесты работают в t.TempDir, без реальных
// systemctl/БД/ключей.FakeServiceRunner записывает stop/start и хранит active.

type FakeServiceRunner struct {
	mu       sync.Mutex
	Active   map[string]bool
	Stopped  []string
	Started  []string
	StopErr  error
	StartErr error
	StopFn   func(svcs ...string) error // если задано — вызывается вместо дефолтного Stop
}

func (f *FakeServiceRunner) IsActive(svc string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Active[svc], nil
}
func (f *FakeServiceRunner) Stop(svcs ...string) error {
	if f.StopFn != nil {
		return f.StopFn(svcs...)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.StopErr != nil {
		return f.StopErr
	}
	f.Stopped = append(f.Stopped, svcs...)
	for _, s := range svcs {
		f.Active[s] = false
	}
	return nil
}
func (f *FakeServiceRunner) Start(svcs ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.StartErr != nil {
		return f.StartErr
	}
	f.Started = append(f.Started, svcs...)
	for _, s := range svcs {
		f.Active[s] = true
	}
	return nil
}

// memStatus — записывает все Write-вызовы (running/done/error) в памяти.
type memStatus struct {
	mu     sync.Mutex
	States []StatusEntry
}
type StatusEntry struct{ State, Message string }

func (m *memStatus) Write(state, message string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.States = append(m.States, StatusEntry{state, message})
	return nil
}
func (m *memStatus) Last() StatusEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.States) == 0 {
		return StatusEntry{}
	}
	return m.States[len(m.States)-1]
}

// buildArchive — собирает tar.gz с заданными записями (path→content).
func buildArchive(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		data := entries[name]
		// директория: имя оканчивается на /
		if strings.HasSuffix(name, "/") {
			if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0755, Size: 0}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// seedPanelDB — создаёт валидную панель-БД с заданным админом/сессией.
func seedPanelDB(t *testing.T, path, adminHash, sessionToken string, extraClients int) {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(`INSERT INTO admins(username,pass_hash,must_change) VALUES('owner',?,0)`, adminHash); err != nil {
		t.Fatal(err)
	}
	st.SetSetting("secret_path", "current-secret")
	st.SetSetting("domain", "current.example.com")
	st.SetSetting("ssh_port", "22022")
	st.SetSetting("setup_done", "1")
	st.SetSetting("version", "test")
	if sessionToken != "" {
		if _, err := st.DB().Exec(`INSERT INTO sessions(token,username,expires) VALUES(?,'owner',9999999999)`, sessionToken); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < extraClients; i++ {
		email := "client" + string(rune('a'+i)) + "@archive.test"
		st.UpsertClient(store.Client{Email: email, UUID: "uuid-" + email, SubID: "sub-" + email, Enabled: true})
	}
}

// adminHash читает pass_hash единственного админа.
func adminHash(t *testing.T, dbPath string) string {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var hash string
	if err := st.DB().QueryRow(`SELECT pass_hash FROM admins WHERE username='owner'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	return hash
}

func sessionCount(t *testing.T, dbPath string) int {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var n int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	return n
}

// readDBFile открывает БД read-only и возвращает map setting→value.
func dbSettings(t *testing.T, dbPath string) map[string]string {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	out := map[string]string{}
	for _, k := range []string{"secret_path", "domain", "ssh_port", "setup_done", "admin_username", "admin_pass_bootstrap"} {
		out[k] = st.GetSetting(k, "")
	}
	return out
}

// makeDeps собирает Deps для теста: все пути в tmpDir, сервисы активны.
func makeDeps(t *testing.T, tmpDir string) (Deps, *FakeServiceRunner, *memStatus) {
	t.Helper()
	svc := &FakeServiceRunner{Active: map[string]bool{"xkit-panel": true, "xray": true}}
	st := &memStatus{}
	return Deps{
		DBPath:         filepath.Join(tmpDir, "panel.db"),
		DataDir:        tmpDir,
		XrayConfigPath: filepath.Join(tmpDir, "xray", "config.json"),
		CamoDir:        filepath.Join(tmpDir, "camo-custom"),
		Services:       svc,
		Status:         st,
	}, svc, st
}

// buildStdArchive — собирает валидный архив с DB+MANIFEST+RESTORE (опц. xray/tunnel)
// по раскладке Layout (пути как backup.Create их кладёт для этого dbPath/DataDir).
func buildStdArchive(t *testing.T, deps Deps, dbData []byte, withXrayTunnel bool) string {
	t.Helper()
	lay := LayoutOf(deps.DBPath, deps.DataDir)
	entries := map[string][]byte{
		lay.DB:       dbData,
		lay.Manifest: []byte("XKIT Panel backup\nversion: test\ndomain: archive.example.com\ncreated: 2026-12-01T00:00:00Z\n"),
		lay.Restore:  []byte("doc\n"),
	}
	if withXrayTunnel {
		entries[lay.Xray] = []byte(`{"routing":{}}`)
		entries[lay.Tunnel] = []byte("TUNNEL_UUID=abc\n")
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	buildArchive(t, archive, entries)
	return archive
}

// stdLayout — Layout для тестовых deps (для прямых PreflightExtract-вызовов).
func stdLayout(deps Deps) Layout { return LayoutOf(deps.DBPath, deps.DataDir) }
