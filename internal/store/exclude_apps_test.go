package store

// Тесты SQLite-settings слоя для списка exclude-apps.
// Контракт: отсутствует setting → Default (без ошибки);
// SQL ошибка / битый JSON / провал валидации → error (fail closed, НЕ fallback);
// SetExcludeApps валидирует+нормализует и НЕ теряет existing при невалидном вводе.

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/appexclude"
)

func TestGetExcludeAppsNoSettingReturnsDefault(t *testing.T) {
	st := openTestExcludeStore(t)
	cfg, err := st.GetExcludeApps()
	if err != nil {
		t.Fatalf("отсутствие setting не должно давать ошибку: %v", err)
	}
	d := appexclude.Default()
	if cfg.Enabled != d.Enabled || len(cfg.ExtraPackages) != 0 || cfg.HappProviderID != "" {
		t.Fatalf("хотим Default %#v, got %#v", d, cfg)
	}
}

func TestSetExcludeAppsPersistAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	in := appexclude.Config{Enabled: true, ExtraPackages: []string{"ru.z.app", "  com.a.app  ", "ru.z.app"}}
	if err := st.SetExcludeApps(in); err != nil {
		t.Fatalf("SetExcludeApps: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	got, err := st2.GetExcludeApps()
	if err != nil {
		t.Fatalf("GetExcludeApps после reopen: %v", err)
	}
	if !got.Enabled {
		t.Fatal("Enabled не сохранён")
	}
	// нормализованное: trim + dedupe + сортировка
	if len(got.ExtraPackages) != 2 || got.ExtraPackages[0] != "com.a.app" || got.ExtraPackages[1] != "ru.z.app" {
		t.Fatalf("нормализованное не сохранено: %v", got.ExtraPackages)
	}
}

func TestSetExcludeAppsDoesNotLoseExistingOnInvalid(t *testing.T) {
	st := openTestExcludeStore(t)
	good := appexclude.Config{Enabled: true, ExtraPackages: []string{"ru.good.app"}}
	if err := st.SetExcludeApps(good); err != nil {
		t.Fatalf("первичная запись: %v", err)
	}
	bad := appexclude.Config{Enabled: true, ExtraPackages: []string{"<script>"}}
	if err := st.SetExcludeApps(bad); err == nil {
		t.Fatal("SetExcludeApps с невалидным вводом должен вернуть ошибку")
	}
	got, err := st.GetExcludeApps()
	if err != nil {
		t.Fatalf("после невалидного ввода чтение не должно падать: %v", err)
	}
	if !got.Enabled || len(got.ExtraPackages) != 1 || got.ExtraPackages[0] != "ru.good.app" {
		t.Fatalf("existing потерян после невалидного ввода: %#v", got)
	}
}

func TestSetExcludeAppsOverbudgetNoSave(t *testing.T) {
	st := openTestExcludeStore(t)
	good := appexclude.Config{Enabled: true, ExtraPackages: []string{"ru.good.app"}}
	if err := st.SetExcludeApps(good); err != nil {
		t.Fatalf("первичная запись: %v", err)
	}
	// длинные валидные ID, превышающие бюджет доставки 2048 байт
	long := "a0." + strings.Repeat("b", 208)
	extras := []string{long}
	for i := 1; i < 12; i++ {
		extras = append(extras, "a"+strconv.Itoa(i)+"."+strings.Repeat("b", 208))
	}
	if err := st.SetExcludeApps(appexclude.Config{Enabled: true, ExtraPackages: extras}); err == nil {
		t.Fatal("overbudget SetExcludeApps должен вернуть ошибку")
	}
	got, err := st.GetExcludeApps()
	if err != nil {
		t.Fatalf("чтение после overbudget: %v", err)
	}
	if len(got.ExtraPackages) != 1 || got.ExtraPackages[0] != "ru.good.app" {
		t.Fatalf("overbudget перезаписал existing: %#v", got)
	}
}

func TestGetExcludeAppsBadJSONFailsClosed(t *testing.T) {
	st := openTestExcludeStore(t)
	if err := st.SetSetting("exclude_apps", "{это не json"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetExcludeApps(); err == nil {
		t.Fatal("битый JSON должен давать ошибку, не fallback к Default")
	}
}

func TestGetExcludeAppsInvalidContentFailsClosed(t *testing.T) {
	st := openTestExcludeStore(t)
	// валидный JSON, но невалидный контент (XSS в extras) — чтение должно падать
	if err := st.SetSetting("exclude_apps", `{"enabled":true,"extra_packages":["<script>"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetExcludeApps(); err == nil {
		t.Fatal("невалидный контент при чтении должен давать ошибку (fail closed)")
	}
}

func TestGetExcludeAppsDBFailClosed(t *testing.T) {
	st := openTestExcludeStore(t)
	st.Close() // любой SQL-запрос должен ошибаться, НЕ fallback к Default
	if _, err := st.GetExcludeApps(); err == nil {
		t.Fatal("SQL-сбой должен давать ошибку, не silent Default")
	}
}

func TestSetExcludeAppsDBFailClosed(t *testing.T) {
	st := openTestExcludeStore(t)
	st.Close()
	if err := st.SetExcludeApps(appexclude.Config{Enabled: true}); err == nil {
		t.Fatal("SQL-сбой при persist должен давать ошибку")
	}
}

func TestSetExcludeAppsHappProviderIDPersisted(t *testing.T) {
	st := openTestExcludeStore(t)
	in := appexclude.Config{Enabled: true, HappProviderID: "abc-123_X"}
	if err := st.SetExcludeApps(in); err != nil {
		t.Fatalf("SetExcludeApps: %v", err)
	}
	got, err := st.GetExcludeApps()
	if err != nil {
		t.Fatalf("GetExcludeApps: %v", err)
	}
	if got.HappProviderID != "abc-123_X" {
		t.Fatalf("happ_provider_id не сохранён: %q", got.HappProviderID)
	}
}

// openTestExcludeStore — изолированная БД для каждого теста.
func openTestExcludeStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}
