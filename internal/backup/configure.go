package backup

import (
	"database/sql"
	"errors"
	"github.com/kambarro/xkit-panel/internal/store"
	"strconv"
	"strings"
)

type queryRow interface{ QueryRow(string, ...any) *sql.Row }

// Never default a failed policy read to plaintext. On versions predating
// encryption only literal "1" enables the timer and Telegram delivery.
func protection(q queryRow) (value, enabled, send string, err error) {
	err = q.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='backup_protection'),''),
 (SELECT value FROM settings WHERE key='backup_enabled'),(SELECT value FROM settings WHERE key='backup_tg_send')`).Scan(&value, &enabled, &send)
	if err != nil {
		return
	}
	for _, flag := range []string{enabled, send} {
		if strings.HasPrefix(flag, locked) != (value != "") {
			err = errPolicy
			return
		}
		x := strings.TrimPrefix(flag, locked)
		if x != "0" && x != "1" {
			err = errPolicy
			return
		}
	}
	if value != "" {
		_, _, err = parseProtection(value)
	}
	return
}
func (m *Manager) Encrypted() (bool, error) {
	v, _, _, e := protection(m.store.DB())
	return v != "", e
}

// Serialize the whole configuration transition with snapshot, publish and send.
func Configure(m *Manager, s *store.Store, body map[string]string) error {
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
	}
	mode, change := body["backup_encrypt"]
	values := map[string]string{}
	for k, v := range body {
		switch k {
		case "backup_enabled", "backup_tg_send":
			if v != "0" && v != "1" {
				return errors.New("неверный переключатель")
			}
			values[k] = v
		case "backup_interval_h", "backup_keep_days", "backup_keep_min":
			n, e := strconv.Atoi(v)
			if e != nil || n < 0 || n > 87600 || k == "backup_interval_h" && n == 0 {
				return errors.New("недопустимый интервал или срок хранения")
			}
			values[k] = v
		}
	}
	if !change && (body["password"] != "" || body["repeat"] != "") {
		return errors.New("нужен явный выбор шифрования")
	}
	var replacement string
	if change {
		if s.GetSetting("expert_mode", "") != "1" {
			return errors.New("для изменения защиты включите экспертный режим")
		}
		switch mode {
		case "1":
			if body["password"] != body["repeat"] {
				return errors.New("пароли не совпадают")
			}
			var err error
			replacement, err = newProtection(body["password"])
			if err != nil {
				return err
			}
		case "0":
			if body["confirm"] != "1" {
				return errors.New("подтвердите отключение защиты")
			}
		default:
			return errors.New("неверный режим защиты")
		}
	}
	tx, err := s.DB().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	value, enabled, send, err := protection(tx)
	if err != nil && !(errors.Is(err, errPolicy) && mode == "1") {
		return err
	}
	if change {
		var expert string
		if tx.QueryRow(`SELECT value FROM settings WHERE key='expert_mode'`).Scan(&expert) != nil || expert != "1" {
			return errors.New("режим изменился")
		}
		value = replacement
		values["backup_protection"] = value
	}
	if values["backup_tg_send"] == "1" {
		recipient, pinned, err := store.BackupRecipient(tx)
		if err != nil {
			return err
		}
		if recipient == "" || recipient != body["recipient"] {
			return errors.New("получатель изменился: откройте настройки заново")
		}
		values["backup_recipient"] = recipient
		if pinned != recipient {
			values["backup_tg_last"] = "0"
			values["backup_tg_failed"] = "0"
		}
	}
	for k, old := range map[string]string{"backup_enabled": enabled, "backup_tg_send": send} {
		v, ok := values[k]
		if !ok {
			v = strings.TrimPrefix(old, locked)
		}
		if v != "1" {
			v = "0"
		}
		if value != "" {
			v = locked + v
		}
		values[k] = v
	}
	for k, v := range values {
		if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}
