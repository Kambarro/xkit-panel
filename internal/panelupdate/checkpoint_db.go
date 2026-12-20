package panelupdate

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kambarro/xkit-panel/internal/store"
)

const checkpointKey = "panel_update_checkpoint:"

// CheckpointReady проверяет именно запрошенный MAIN, а не произвольную версию панели.
func CheckpointReady(db *sql.DB, version string) error {
	if db == nil || !IsCheckpoint(version) {
		return fmt.Errorf("невозможно проверить обязательную версию MAIN %q", version)
	}
	var ready bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM settings WHERE key=? AND value IN (?,?))`,
		checkpointKey+version, version, "fresh:"+version).Scan(&ready); err != nil {
		return fmt.Errorf("проверка MAIN %s: %w", version, err)
	}
	if !ready {
		return fmt.Errorf("сначала установите и запустите обязательную версию MAIN %s", version)
	}
	return nil
}

func checkExistingDB(path, required string) error {
	db, err := openSnapshotDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if required == "" {
		var exists bool
		return db.QueryRow(`SELECT EXISTS (SELECT 1 FROM settings)`).Scan(&exists)
	}
	return CheckpointReady(db, required)
}

// PanelDBPath возвращает один путь для проверки SQLite и последующего открытия.
func PanelDBPath(path string) (string, error) {
	invalid := fmt.Errorf("некорректный путь к БД панели")
	// До Abs: иначе URI file: и :memory: станут буквальными именами файлов.
	dir, name := filepath.Split(path)
	if name == "" || name == "." || name == ".." || path == ":memory:" ||
		strings.HasPrefix(path, "file:") || strings.ContainsAny(path, "?\x00") {
		return "", invalid
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if strings.Contains(abs, "?") {
		return "", invalid
	}
	// Abs убирает link/.. лексически. Сверяем каталоги даже для ещё не созданной БД.
	if strings.Contains(dir, "..") {
		raw, err := os.Stat(dir)
		clean, cleanErr := os.Stat(filepath.Dir(abs))
		if err != nil || cleanErr != nil || !os.SameFile(raw, clean) {
			return "", invalid
		}
	}
	return abs, nil
}

// OpenPanelStore проверяет исходную БД до запуска необратимых миграций store.Open.
func OpenPanelStore(path, version string) (*store.Store, error) {
	required, err := RequiredCheckpoint(version)
	if err != nil {
		return nil, err
	}
	path, err = PanelDBPath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	fresh := os.IsNotExist(err)
	switch {
	case fresh:
		// O_EXCL исключает битый симлинк и конкурентное создание чужой БД.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular() || info.Size() == 0:
		return nil, fmt.Errorf("ожидается непустой файл БД панели")
	default:
		if err := checkExistingDB(path, required); err != nil {
			return nil, err
		}
	}
	st, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	// Новый файл уже создан по текущей схеме, без обновления со старой БД.
	if fresh && required != "" {
		err = recordCheckpoint(st, required, "fresh:"+required)
	}
	if err == nil && IsCheckpoint(version) {
		err = recordCheckpoint(st, version, version)
	}
	if err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

func recordCheckpoint(st *store.Store, version, value string) error {
	if err := st.SetSetting(checkpointKey+version, value); err != nil {
		return fmt.Errorf("подтверждение MAIN %s: %w", version, err)
	}
	return CheckpointReady(st.DB(), version)
}

// CheckMigrationPrerequisite never starts migrations or records a successful MAIN.
// Rescue commands and restored archives also reach store.Open before normal startup.
func CheckMigrationPrerequisite(path, version string) error {
	path, err := PanelDBPath(path)
	if err != nil {
		return err
	}
	return checkPrerequisite(path, version)
}

func checkPrerequisite(path, version string) error {
	required, err := RequiredCheckpoint(version)
	if err != nil || required == "" {
		return err
	}
	return checkExistingDB(path, required)
}

// CheckDatabaseForVersion сохраняет проверку схемы и целостности старого Recovery.
func CheckDatabaseForVersion(path, version string) error {
	path, err := PanelDBPath(path)
	if err != nil {
		return err
	}
	if err := checkPrerequisite(path, version); err != nil {
		return err
	}
	return CheckDatabase(path)
}
