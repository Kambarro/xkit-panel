package restore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Slice 1 (R02 + R03-IO): restore обязан сохранить ТЕКУЩИХ админов (pass_hash из
// текущей панели, не архива), очистить sessions (не импортировать архивные),
// оставить текущие domain/secret/ssh_port/admin_username/admin_pass_bootstrap,
// и перенести клиентов/UUID из архива. До фикса (rescue.go) архивный pass_hash
// побеждал, sessions импортировались, identity из архива проникала.
func TestApplyPreservesCurrentAdminsAndClearsSessions(t *testing.T) {
	tmp := t.TempDir()
	deps, svc, st := makeDeps(t, tmp)

	// Текущая панель: CURRENT_HASH + живая сессия + identity.
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "current-session", 0)

	// Архив: ARCHIVE_HASH + старая сессия + 2 клиента + чужие identity/bootstrap.
	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "archived-session", 2)
	if st2, err := store.Open(archDB); err == nil {
		st2.SetSetting("secret_path", "archive-secret")
		st2.SetSetting("domain", "archive.example.com")
		st2.SetSetting("ssh_port", "33333")
		st2.SetSetting("admin_username", "archive-owner")
		st2.SetSetting("admin_pass_bootstrap", "archive-fp")
		st2.Close()
	}
	archData, err := os.ReadFile(archDB)
	if err != nil {
		t.Fatal(err)
	}
	archive := buildStdArchive(t, deps, archData, true)

	if err := Apply(archive, deps); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// 1. Текущий пароль сохранён — не архивный.
	if h := adminHash(t, deps.DBPath); h != "CURRENT_HASH" {
		t.Fatalf("admin pass_hash = %q, want CURRENT_HASH", h)
	}
	// 2. Сессии очищены — архивная не импортирована, текущая тоже убита.
	if n := sessionCount(t, deps.DBPath); n != 0 {
		t.Fatalf("sessions = %d, want 0", n)
	}
	// 3. Identity-настройки текущие (включая bootstrap), не архивные.
	s := dbSettings(t, deps.DBPath)
	if s["secret_path"] != "current-secret" {
		t.Errorf("secret_path = %q, want current-secret", s["secret_path"])
	}
	if s["domain"] != "current.example.com" {
		t.Errorf("domain = %q, want current.example.com", s["domain"])
	}
	if s["ssh_port"] != "22022" {
		t.Errorf("ssh_port = %q, want 22022", s["ssh_port"])
	}
	if s["admin_username"] == "archive-owner" {
		t.Errorf("admin_username = archive-owner (из архива) — должен быть текущий/пустой")
	}
	if s["admin_pass_bootstrap"] == "archive-fp" {
		t.Errorf("admin_pass_bootstrap = archive-fp (из архива) — должен быть текущий/пустой")
	}
	// 4. Клиенты/UUID/subID из архива сохранены.
	if c := clientCount(t, deps.DBPath); c != 2 {
		t.Errorf("clients = %d, want 2 (из архива)", c)
	}
	// 5. Сервисы: были активны → остановлены → запущены обратно.
	if len(svc.Stopped) == 0 {
		t.Error("сервисы не остановлены")
	}
	if !svc.Active["xray"] || !svc.Active["xkit-panel"] {
		t.Error("активные сервисы не перезапущены")
	}
	// 6. Статус: done.
	if st.Last().State != "done" {
		t.Errorf("status = %q, want done", st.Last().State)
	}
}

// Slice 2 (R03): невалидный архив (мусор вместо SQLite) отклоняется ДО остановки
// сервисов. До фикса analyze/apply не проверяли integrity и стопали сервисы.
func TestApplyRejectsInvalidArchiveBeforeStop(t *testing.T) {
	tmp := t.TempDir()
	deps, svc, st := makeDeps(t, tmp)
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "current-session", 0)

	archive := buildStdArchive(t, deps, []byte("NOT A DATABASE - garbage"), false)

	err := Apply(archive, deps)
	if err == nil {
		t.Fatal("Apply должен отклонить мусорный архив, вернул nil")
	}
	if len(svc.Stopped) != 0 {
		t.Errorf("сервисы остановлены (%v) — preflight должен работать ДО stop", svc.Stopped)
	}
	if h := adminHash(t, deps.DBPath); h != "CURRENT_HASH" {
		t.Errorf("current hash = %q, want CURRENT_HASH (панель не должна меняться)", h)
	}
	if st.Last().State != "error" {
		t.Errorf("status = %q, want error", st.Last().State)
	}
}

// Slice (R02 empty-replace): пустое текущее DOMAIN/secret тоже заменяет архивное.
func TestApplyEmptyCurrentIdentityReplacesArchive(t *testing.T) {
	tmp := t.TempDir()
	deps, _, _ := makeDeps(t, tmp)
	// Текущая панель: БЕЗ domain/secret_path (пусто) + admin.
	stCur, _ := store.Open(deps.DBPath)
	stCur.DB().Exec(`INSERT INTO admins(username,pass_hash,must_change) VALUES('owner','CURRENT_HASH',0)`)
	stCur.SetSetting("setup_done", "1")
	// domain/secret_path НЕ задаём (пусто).
	stCur.Close()

	// Архив: с domain/secret_path (должны быть затёрты пустым текущим).
	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "", 0)
	if st2, _ := store.Open(archDB); st2 != nil {
		st2.SetSetting("domain", "archive.example.com")
		st2.SetSetting("secret_path", "archive-secret")
		st2.Close()
	}
	archData, _ := os.ReadFile(archDB)
	archive := buildStdArchive(t, deps, archData, false)

	if err := Apply(archive, deps); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	s := dbSettings(t, deps.DBPath)
	if s["domain"] != "" {
		t.Errorf("domain = %q, want пусто (текущее пустое заменяет архивное)", s["domain"])
	}
	if s["secret_path"] != "" {
		t.Errorf("secret_path = %q, want пусто", s["secret_path"])
	}
	if h := adminHash(t, deps.DBPath); h != "CURRENT_HASH" {
		t.Errorf("admin hash = %q, want CURRENT_HASH", h)
	}
}

func clientCount(t *testing.T, dbPath string) int {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var n int
	st.DB().QueryRow(`SELECT COUNT(*) FROM clients`).Scan(&n)
	return n
}
