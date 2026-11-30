package store

// SavePassportResult сохраняет последний текстовый отчёт диагностики ноды.
func (s *Store) SavePassportResult(nodeID, kind, output string) error {
	return s.SetSetting("passport_"+nodeID+"_"+kind, output)
}

// PassportResult возвращает сохранённый отчёт или пустую строку.
func (s *Store) PassportResult(nodeID, kind string) string {
	return s.GetSetting("passport_"+nodeID+"_"+kind, "")
}
