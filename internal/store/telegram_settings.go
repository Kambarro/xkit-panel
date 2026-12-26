package store

// Keep the owner and the bot identity together, including during reconfiguration.
func (s *Store) SaveTelegramSettings(token, admin string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`UPDATE settings SET value='' WHERE key='tg_bot_username' AND COALESCE((SELECT value FROM settings WHERE key='tg_token'),'')<>?`, token); err != nil {
		return err
	}
	if _, err = tx.Exec(upsertSettingSQL, "tg_token", token); err != nil {
		return err
	}
	if _, err = tx.Exec(upsertSettingSQL, "tg_admin", admin); err != nil {
		return err
	}
	return tx.Commit()
}
