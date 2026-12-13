package store

// CurrentClientsByNode — число актуальных уникальных enabled-клиентов на
// каждой ноде. Переиспользует семантику CurrentAssignments (только текущее
// закрепление: базовая строка страны клиента + живые явные country-варианты;
// устаревшие QA-строки скрыты). Дубль того же email на одной ноде считается
// за 1; действительный доп.маршрут на другой ноде считается на этой ноде
// (сумма по нодам может превышать общее число клиентов). Удалённые/disabled
// клиенты нагрузкой не считаются. Используется в UI/нагрузке/quality — НЕ для
// failover/node-deletion (там нужны RAW AssignmentsByNode со всей историей).
// При ошибке чтения возвращает error — вызывающий НЕ должен подменять его
// ложным нулём (SQLite MaxOpenConns=1: без вложенных query при открытых rows).
func (s *Store) CurrentClientsByNode() (map[string]int, error) {
	cur, err := s.CurrentAssignments()
	if err != nil {
		return nil, err
	}
	return AssignedCounts(cur), nil
}

// AssignedCounts counts saved routes, not occupied online slots.
func AssignedCounts(cur []CurrentAssignment) map[string]int {
	// nodeID → set уникальных email (дубль на одной ноде = 1)
	seen := map[string]map[string]bool{}
	for _, a := range cur {
		if !a.Enabled {
			continue // disabled — не нагрузка
		}
		if seen[a.NodeID] == nil {
			seen[a.NodeID] = map[string]bool{}
		}
		seen[a.NodeID][a.Email] = true
	}
	out := map[string]int{}
	for node, emails := range seen {
		out[node] = len(emails)
	}
	return out
}
