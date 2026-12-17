package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
)

// Режим маршрутизации мастера (решение владельца 2026-11-26):
// '' = авто (solo без нод / ru-direct с нодами — текущее поведение, не ломаем),
// solo = всё direct с мастера, ru-direct = РФ direct остальное через ноды,
// antifilter = заблокированное через ноды, остальное direct.
// Хранится в settings routing_mode; antifilter недоступен в соло (нет нод).

func (s *Store) RoutingMode() string {
	return s.GetSetting("routing_mode", "")
}

// EffectiveRoutingMode — фактический режим с учётом наличия нод.
// ru-direct и antifilter без нод деградируют в solo: туннеля нет.
func (s *Store) EffectiveRoutingMode(hasNodes bool) string {
	return effectiveRoutingMode(s.RoutingMode(), hasNodes)
}
func effectiveRoutingMode(mode string, hasNodes bool) string {
	switch mode {
	case "solo":
		return "solo"
	case "ru-direct":
		if !hasNodes {
			return "solo"
		}
		return "ru-direct"
	case "antifilter":
		if !hasNodes {
			return "solo"
		}
		return "antifilter"
	default: // авто — текущее поведение панели
		if hasNodes {
			return "ru-direct"
		}
		return "solo"
	}
}

func validateRoutingMode(mode string) error {
	switch mode {
	case "", "solo", "ru-direct", "antifilter":
		return nil
	}
	return errInvalidRoutingMode
}

func (s *Store) SetRoutingMode(mode string) error {
	if err := validateRoutingMode(mode); err != nil {
		return err
	}
	return s.SetSetting("routing_mode", mode)
}

// SeedRoutingModeDefault задаёт дефолт новой установки ровно один раз.
// Маркер защищает последующий осознанный выбор пользователя, включая «Авто».
func (s *Store) SeedRoutingModeDefault() error {
	if s.GetSetting("routing_mode_seeded", "") == "1" {
		return nil
	}
	if s.RoutingMode() == "" {
		if err := s.SetRoutingMode("ru-direct"); err != nil {
			return err
		}
	}
	return s.SetSetting("routing_mode_seeded", "1")
}

var errInvalidRoutingMode = &invalidModeError{}

type invalidModeError struct{}

func (*invalidModeError) Error() string {
	return "неизвестный режим маршрутизации (solo|ru-direct|antifilter|пусто=авто)"
}

// AntifilterMargin — expert-флаг «с /24-запасом»: добавлять allyouneed.lst
// (суммаризация, 86.5% адресов — спекулятивные соседи). По умолчанию ВЫКЛ:
// точный состав ipresolve ∪ subnet ∪ community (решение владельца).
func (s *Store) AntifilterMargin() bool {
	return s.GetSetting("antifilter_margin", "") == "1"
}

func (s *Store) SetAntifilterMargin(on bool) error {
	v := ""
	if on {
		v = "1"
	}
	return s.SetSetting("antifilter_margin", v)
}

// AlwaysRules — правила владельца «Всегда через ноду»/«Всегда напрямую» поверх
// любого режима. Хранятся нормализованными (routing.ValidateAlwaysRules на входе API).
func (s *Store) AlwaysRules() routing.AlwaysRules {
	var ar routing.AlwaysRules
	raw := s.GetSetting("always_rules", "")
	if raw != "" {
		json.Unmarshal([]byte(raw), &ar)
	}
	return ar
}

func (s *Store) SetAlwaysRules(ar routing.AlwaysRules) error {
	raw, _ := json.Marshal(ar)
	return s.SetSetting("always_rules", string(raw))
}

// AntifilterState — статус фонового обновления blocked-списка (для UI).
// Source: live (antifilter lst) | cache (кеш lst) | fallback (runetfreedom dat) | "" (нет данных).
type AntifilterState struct {
	Digests     map[string]string `json:"digests,omitempty"` // SHA-256 verified local artifacts
	Source      string            `json:"source"`
	PrefixCount int               `json:"prefix_count"`
	LastFetch   int64             `json:"last_fetch"`  // unix: последняя успешная загрузка antifilter lst
	UpdatedAt   int64             `json:"updated_at"`  // unix: последняя успешная генерация/замена dat
	Stale       bool              `json:"stale"`       // кеш старше 48ч
	Error       string            `json:"error"`       // последняя ошибка (для UI)
	ETags       map[string]string `json:"etags"`       // ETag по каждому источнику
	Sources     []string          `json:"sources"`     // какие lst вошли в набор
	GeositeAt   int64             `json:"geosite_at"`  // unix: обновление geosite-ru-only.dat
	FallbackAt  int64             `json:"fallback_at"` // unix: переход на fallback
	Domains     int               `json:"domains"`     // доменов в geosite RU-BLOCKED (информативно)
	DatFile     string            `json:"dat_file"`    // активный A/B-файл xkit-blocked (hot-reload без кеша ядра)
}

func (s *Store) AntifilterState() AntifilterState {
	st, _ := s.AntifilterStateChecked()
	return st
}
func (s *Store) AntifilterStateChecked() (AntifilterState, error) {
	return s.AntifilterStateCheckedContext(context.Background())
}
func (s *Store) AntifilterStateCheckedContext(ctx context.Context) (AntifilterState, error) {
	var raw string
	var st AntifilterState
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM settings WHERE key='antifilter_state'),'')`).Scan(&raw); err != nil {
		return st, err
	}
	if raw == "" {
		return st, nil
	}
	if !strings.HasPrefix(strings.TrimSpace(raw), "{") || json.Unmarshal([]byte(raw), &st) != nil || strings.ContainsAny(st.DatFile, `/\`) || st.DatFile == ".." || st.DatFile == "." {
		return AntifilterState{}, fmt.Errorf("invalid antifilter manifest")
	}
	return st, nil
}

func (s *Store) SetAntifilterState(st AntifilterState) error {
	raw, _ := json.Marshal(st)
	return s.SetSetting("antifilter_state", string(raw))
}
