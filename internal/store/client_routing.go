package store

import (
	"context"
	"encoding/json"
	"fmt"
)

// ClientRouting — per-client роутинг (P2, козырь: наш дефолт + кастом клиента поверх).
// routing_mode: default (только наш) | custom (наш + его правила).
// custom_rules: JSON {direct_sites[],proxy_sites[],block_sites[],direct_ip[],proxy_ip[],block_ip[]}.
// allow_custom_routing: тумблер владельца (0=запретить клиенту кастом).

type CustomRules struct {
	DirectSites []string `json:"direct_sites"`
	ProxySites  []string `json:"proxy_sites"`
	BlockSites  []string `json:"block_sites"`
	DirectIP    []string `json:"direct_ip"`
	ProxyIP     []string `json:"proxy_ip"`
	BlockIP     []string `json:"block_ip"`
}

func (s *Store) ClientRouting(email string) (mode string, rules CustomRules, allowed bool) {
	var raw string
	var allow int
	s.db.QueryRow(`SELECT routing_mode,custom_rules,allow_custom_routing FROM clients WHERE email=?`, email).Scan(&mode, &raw, &allow)
	if mode == "" {
		mode = "default"
	}
	allowed = allow == 1
	if raw != "" {
		json.Unmarshal([]byte(raw), &rules)
	}
	return
}

func (s *Store) SetClientRouting(email, mode string, rules CustomRules) error {
	raw, _ := json.Marshal(rules)
	_, err := s.db.Exec(`UPDATE clients SET routing_mode=?,custom_rules=? WHERE email=?`, mode, string(raw), email)
	return err
}

func (s *Store) SetAllowCustomRouting(email string, allow bool) error {
	en := 0
	if allow {
		en = 1
	}
	_, err := s.db.Exec(`UPDATE clients SET allow_custom_routing=? WHERE email=?`, en, email)
	return err
}

// AdsBlockLevels loads routing presets in one query. A failed read must
// not be treated as an instruction to switch off filtering for everyone.
func (s *Store) AdsBlockLevels() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT email,ads_block FROM clients`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	levels := make(map[string]int)
	for rows.Next() {
		var email string
		var level int
		if err := rows.Scan(&email, &level); err != nil {
			return nil, err
		}
		levels[email] = level
	}
	return levels, rows.Err()
}

// AdsBlock — фиксированный пресет клиента: 0=выкл, 1=реклама, 2=реклама+трекеры.
func (s *Store) AdsBlock(email string) int {
	level, _ := s.AdsBlockChecked(context.Background(), email)
	return level
}

// AdsBlockChecked distinguishes an explicit opt-out from an unreadable preset.
func (s *Store) AdsBlockChecked(ctx context.Context, email string) (int, error) {
	var level int
	if err := s.db.QueryRowContext(ctx, `SELECT ads_block FROM clients WHERE email=?`, email).Scan(&level); err != nil {
		return 0, err
	}
	if level < 0 || level > 2 {
		return 0, fmt.Errorf("invalid ad filter level")
	}
	return level, nil
}

func (s *Store) SetAdsBlock(email string, level int) error {
	if level < 0 || level > 2 {
		return fmt.Errorf("ads_block: допустимы уровни 0..2")
	}
	_, err := s.db.Exec(`UPDATE clients SET ads_block=?,updated_at=strftime('%s','now') WHERE email=?`, level, email)
	return err
}
