package store

import (
	"context"
	"fmt"
	"strings"
)

// CurrentAssignment — актуальная строка sticky-карты: текущее закрепление
// клиента за нодой (не сырые строки assignments, где живут устаревшие варианты).
type CurrentAssignment struct {
	Email        string
	Country      string // страна назначения (при failover ≠ clients.country)
	NodeID       string
	NodeName     string
	NodeCountry  string
	Status       string
	FailoverFrom string
	Variant      bool // true = явный country-вариант (не базовое закрепление)
	Enabled      bool // клиент включён (для счётчика нагрузки: disabled не считается)
}

// BaseAssignment returns the same route for the UI, planner and Xray.
// list is a single user's rows, ordered by readAssignments (freshest first).
func BaseAssignment(list []Assignment, country string) *Assignment {
	for i := range list {
		if SameCountry(list[i].Country, country) {
			return &list[i]
		}
	}
	if len(list) > 0 {
		return &list[0]
	}
	return nil
}

func SameCountry(a, b string) bool   { return a == b || AnyCountry(a) && AnyCountry(b) }
func AnyCountry(country string) bool { return country == "" || strings.EqualFold(country, "any") }

// CurrentAssignments — ТОЛЬКО актуальные назначения для sticky-карты.
// Семантика assignments: PRIMARY KEY(email,country); строка — «клиент
// назначался на ноду страны country». После смены clients.country старые
// строки остаются (failover их дочинивает лишь частично) — это история, не
// текущее закрепление. Актуальное базовое = строка страны клиента (” и any
// взаимозаменяемы) — тот же выбор, что делает syncAllRules (fallback list[0]
// если строки страны нет). Явный country-вариант (второе устройство с другой
// страной) показываем дополнительно, только если его нода отличается от
// базовой и жива/включена. Устаревшие варианты (QA-наследие client: ”/any →
// node-us при country=NL) сюда не попадают — БД не чистим.
func (s *Store) CurrentAssignments() ([]CurrentAssignment, error) {
	return s.CurrentAssignmentsContext(context.Background())
}
func (s *Store) CurrentAssignmentsContext(ctx context.Context) ([]CurrentAssignment, error) {
	updatedAt := make(map[[2]string]int64)
	assigns, err := s.readAssignments(ctx, updatedAt)
	if err != nil {
		return nil, err
	}
	byEmail := map[string][]Assignment{}
	var order []string
	for _, a := range assigns {
		if _, ok := byEmail[a.Email]; !ok {
			order = append(order, a.Email)
		}
		byEmail[a.Email] = append(byEmail[a.Email], a)
	}
	// имя/страна/health ноды одним запросом (MaxOpenConns=1: без вложенных query)
	type ninfo struct {
		name, country, health string
		enabled               bool
	}
	nodes := map[string]ninfo{}
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,country,health,enabled FROM nodes`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var ni ninfo
		var en int
		if err := rows.Scan(&id, &ni.name, &ni.country, &ni.health, &en); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan assignment node: %w", err)
		}
		ni.enabled = en == 1
		nodes[id] = ni
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	clients, err := s.AllClientsContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("read assignment clients: %w", err)
	}
	byClient := make(map[string]Client, len(clients))
	for _, cl := range clients {
		byClient[cl.Email] = cl
	}
	var out []CurrentAssignment
	for _, email := range order {
		cl, ok := byClient[email]
		if !ok {
			continue
		}
		list := byEmail[email]
		base := BaseAssignment(list, cl.Country)
		mk := func(a *Assignment, variant bool) CurrentAssignment {
			ca := CurrentAssignment{Email: email, Country: a.Country, NodeID: a.NodeID,
				Status: a.Status, FailoverFrom: a.FailoverFrom, Variant: variant, Enabled: cl.Enabled}
			if n, ok := nodes[a.NodeID]; ok {
				ca.NodeName, ca.NodeCountry = n.name, n.country
			} else {
				ca.NodeName = a.NodeID // нода удалена из БД — показываем id, не теряем строку
			}
			return ca
		}
		out = append(out, mk(base, false))
		// Исключение владельца: ВТОРОЕ УСТРОЙСТВО на явном country-варианте
		// другой ноды показываем дополнительно. Признак актуальности варианта —
		// строка СВЕЖЕЕ базовой (updated_at): после смены страны PushAssignment
		// обновляет базовую строку, устаревшие варианты (QA-мусор ''/any/US у
		// client) остаются СТАРШЕ базы и скрываются. Вариант младше базы =
		// назначен после последнего выбора страны (второе устройство).
		// Дополнительно: нода живая/включена, страна явная, не дубль базовой.
		for i := range list {
			a := &list[i]
			if a == base || AnyCountry(a.Country) {
				continue
			}
			if a.Country == cl.Country || a.NodeID == base.NodeID {
				continue
			}
			if n, ok := nodes[a.NodeID]; !ok || !n.enabled || RouteUnavailable(n.health) {
				continue
			}
			if updatedAt[[2]string{a.Email, a.Country}] <= updatedAt[[2]string{base.Email, base.Country}] {
				continue
			}
			out = append(out, mk(a, true))
		}
	}
	return out, nil
}
