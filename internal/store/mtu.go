package store

import (
	"errors"
	"strconv"
)

// MTU-регулировка туннелей. УРОК владельца: «для каскада что для подключения
// клиентов нужна регулировка mtu иногда это очень решает». 0 = наследовать дефолт.
// Отдельные хелперы (как node_capacity) — НЕ трогаем существующие Scan-запросы
// (урок: рассинхрон SELECT/Scan ломает per-user rules).
//
// ДВа туннеля = два независимых MTU (директива владельца 2026-12-03):
//   - КЛИЕНТ → МАСТЕР  (входящее плечо; мобилка/PPPoE/ТСПУ) → ClientMTU / mtu_default_client
//   - МАСТЕР → НОДА    (каскад; xray-TCP или AWG/UDP)        → NodeMTU   / mtu_default_node
// Мастер терминирует туннель 1 и заново инкапсулирует в туннель 2, поэтому MTU
// каждого плеча независим — это НЕ один сквозной MTU.

// MTU bounds: AWG inner должен влезть с padding/trailers во внешний UDP ≤1500.
const (
	MTUMin     = 1000
	MTUMax     = 1420
	MTUDefault = 1280
)

// defaultMTU — дефолт MTU по ключу настроек (clamped к границам), иначе 1280.
func (s *Store) defaultMTU(key string) int {
	if v := s.GetSetting(key, ""); v != "" {
		if n, e := strconv.Atoi(v); e == nil && n >= MTUMin && n <= MTUMax {
			return n
		}
	}
	return MTUDefault
}

func (s *Store) setDefaultMTU(key string, n int) {
	if n == 0 {
		n = MTUDefault
	}
	if n < MTUMin {
		n = MTUMin
	}
	if n > MTUMax {
		n = MTUMax
	}
	s.SetSetting(key, strconv.Itoa(n))
}

// DefaultClientMTU — дефолт MTU туннеля КЛИЕНТ→МАСТЕР (inherit для клиентов без своего MTU).
func (s *Store) DefaultClientMTU() int { return s.defaultMTU("mtu_default_client") }

func (s *Store) SetDefaultClientMTU(n int) { s.setDefaultMTU("mtu_default_client", n) }

// DefaultNodeMTU — дефолт MTU туннеля МАСТЕР→НОДА (inherit для нод без своего MTU).
func (s *Store) DefaultNodeMTU() int { return s.defaultMTU("mtu_default_node") }

func (s *Store) SetDefaultNodeMTU(n int) { s.setDefaultMTU("mtu_default_node", n) }

// NodeMTU — effective MTU каскада МАСТЕР→НОДА (свой или нодовый дефолт).
func (s *Store) NodeMTU(id string) int {
	var n int
	s.db.QueryRow(`SELECT mtu FROM nodes WHERE id=?`, id).Scan(&n)
	if n >= MTUMin && n <= MTUMax {
		return n
	}
	return s.DefaultNodeMTU()
}

func (s *Store) SetNodeMTU(id string, n int) {
	if n != 0 && (n < MTUMin || n > MTUMax) {
		return
	}
	s.execLogged(`UPDATE nodes SET mtu=? WHERE id=?`, n, id)
}

// CompareAndSetNodeMTU prevents a failed job from rolling back someone else's edit.
func (s *Store) CompareAndSetNodeMTU(id string, previous, next int) error {
	var written int
	return s.db.QueryRow(`UPDATE nodes SET mtu=? WHERE id=? AND mtu=? RETURNING mtu`, next, id, previous).Scan(&written)
}

// ClientMTU — effective MTU туннеля КЛИЕНТ→МАСТЕР (свой или клиентский дефолт).
func (s *Store) ClientMTU(email string) int {
	var n int
	s.db.QueryRow(`SELECT mtu FROM clients WHERE email=?`, email).Scan(&n)
	if n >= MTUMin && n <= MTUMax {
		return n
	}
	return s.DefaultClientMTU()
}

// SetClientMTU reports the value from this write, not a later edit of the same client.
func (s *Store) SetClientMTU(email string, n int) (int, error) {
	if n != 0 && (n < MTUMin || n > MTUMax) {
		return 0, errors.New("invalid client MTU")
	}
	var saved int
	if err := s.db.QueryRow(`UPDATE clients SET mtu=? WHERE email=? RETURNING mtu`, n, email).Scan(&saved); err != nil {
		return 0, err
	}
	if saved == 0 {
		return s.DefaultClientMTU(), nil
	}
	return saved, nil
}

// LastGoodCfg — последний рабочий конфиг ноды (откат при провале туннеля).
func (s *Store) NodeLastGoodCfg(id string) string {
	var c string
	s.db.QueryRow(`SELECT last_good_cfg FROM nodes WHERE id=?`, id).Scan(&c)
	return c
}

func (s *Store) SetNodeLastGoodCfg(id, cfg string) {
	s.execLogged(`UPDATE nodes SET last_good_cfg=? WHERE id=?`, cfg, id)
}
