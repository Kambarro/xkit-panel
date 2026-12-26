package store

// SetNodeCapacity задаёт ёмкость ноды (клиентов = 100% загрузки). 0 → дефолт из настроек.
func (s *Store) SetNodeCapacity(id string, capacity int) error {
	if capacity < 0 {
		capacity = 0
	}
	_, err := s.db.Exec(`UPDATE nodes SET capacity=? WHERE id=?`, capacity, id)
	return err
}
