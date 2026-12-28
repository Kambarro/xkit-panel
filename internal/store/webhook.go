package store

import "errors"

// A nil field leaves the saved value untouched; the editor never needs to retrieve credentials.
func (s *Store) SaveWebhookSettings(url, secret, events *string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, field := range []struct {
		key   string
		value *string
	}{
		{"webhook_url", url}, {"webhook_secret", secret}, {"webhook_events", events},
	} {
		if field.value == nil {
			continue
		}
		result, err := tx.Exec(upsertSettingSQL, field.key, *field.value)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.New("webhook setting not written")
		}
	}
	// webhook_* events never go to EventHook. Commit the receipt with the settings.
	result, err := tx.Exec(`INSERT INTO events(kind,severity,message,meta) VALUES('webhook_config','ok','сохранены настройки уведомлений по HTTP','{}')`)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("webhook audit not written")
	}
	return tx.Commit()
}

// WebhookSettings reads one snapshot so a URL can never be combined with another receiver's key.
type WebhookSettings struct {
	URL, Secret, Events string
}

func (s *Store) WebhookSettings() (WebhookSettings, error) {
	var c WebhookSettings
	err := s.db.QueryRow(`SELECT
 COALESCE((SELECT value FROM settings WHERE key='webhook_url'),''),
 COALESCE((SELECT value FROM settings WHERE key='webhook_secret'),''),
 COALESCE((SELECT value FROM settings WHERE key='webhook_events'),'')`).Scan(&c.URL, &c.Secret, &c.Events)
	return c, err
}
