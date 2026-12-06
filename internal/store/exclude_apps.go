package store

// exclude_apps.go — SQLite-settings слой для списка Android bypass-приложений.
// Хранится в settings ключом exclude_apps (JSON appexclude.Config). Миграция НЕ
// нужна: settings-таблица уже существует (default_routing и др.); lazy reading
// по отсутствию ключа даёт Default — строка не создаётся без необходимости.
//
// Контракт fail-closed: SQL-ошибка / битый JSON / провал валидации при чтении
// возвращают error (НЕ fallback к успешному Default). GetSetting проглатывает
// SQL-ошибки, поэтому читаем settings напрямую, различая sql.ErrNoRows.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/kambarro/xkit-panel/internal/appexclude"
)

const excludeAppsSettingKey = "exclude_apps"

// GetExcludeApps возвращает сохранённую конфигурацию списка exclude-apps.
//
//   - setting отсутствует (sql.ErrNoRows) → appexclude.Default(), nil (opt-in).
//   - SQL-ошибка → Config{}, error (fail closed, НЕ silent Default).
//   - битый JSON → Config{}, error.
//   - контент невалиден (Normalize) → Config{}, error (защита от ручной правки БД).
//
// Возвращаемая Config проходит Normalize (каноническая форма), даже если в БД
// хранилась не-каноническая, но валидная запись.
func (s *Store) GetExcludeApps() (appexclude.Config, error) {
	var raw string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, excludeAppsSettingKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return appexclude.Default(), nil
	}
	if err != nil {
		return appexclude.Config{}, fmt.Errorf("exclude_apps: чтение settings: %w", err)
	}

	var cfg appexclude.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return appexclude.Config{}, fmt.Errorf("exclude_apps: битый JSON settings: %w", err)
	}

	norm, err := appexclude.Normalize(cfg)
	if err != nil {
		// fail closed: не отдаём невалидный конфиг как успешный Default
		return appexclude.Config{}, fmt.Errorf("exclude_apps: невалидный сохранённый конфиг: %w", err)
	}
	return norm, nil
}

// SetExcludeApps валидирует+нормализует конфиг и сохраняет его в settings.
//
//   - Normalize(cfg) → при ошибке возвращаем её НЕ трогая БД (existing не теряется).
//   - persist нормализованного JSON через SetSetting; SQL-ошибка возвращается.
//
// Таким образом невалидный ввод никогда не перезаписывает сохранённое значение,
// а сохраняемая запись всегда каноническая и проходит дальнейшую GetExcludeApps.
func (s *Store) SetExcludeApps(cfg appexclude.Config) error {
	norm, err := appexclude.Normalize(cfg)
	if err != nil {
		return err // *ValidationError — не трогаем existing
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return fmt.Errorf("exclude_apps: кодирование JSON: %w", err)
	}
	if err := s.SetSetting(excludeAppsSettingKey, string(raw)); err != nil {
		return fmt.Errorf("exclude_apps: запись settings: %w", err)
	}
	return nil
}
