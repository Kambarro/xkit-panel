package store

import (
	"context"
	"errors"
	"time"
)

// Keep the pre-upgrade warning level until an administrator changes it.
const DefaultNodeWarning = 80

// NodeBilling — трафик-бюджет ноды под биллинг хостера (P1 #5, Remnawave).
// Порог предупреждения и порог остановки назначений независимы.
type NodeBilling struct {
	WarningPct        int     `json:"warning_pct"` // 0 inherits; independent of Threshold
	DefaultWarningPct int     `json:"default_warning_pct"`
	Threshold         int     `json:"threshold"`
	AlertLevel        int     `json:"-"`
	LimitGB           int     `json:"limit_gb"`     // 0 = без лимита
	UsedBytes         int64   `json:"used_bytes"`   // накоплено за период
	ResetDay          int     `json:"reset_day"`    // день месяца сброса (1-28)
	PeriodStart       int64   `json:"period_start"` // unix ts начала периода
	Multiplier        float64 `json:"multiplier"`   // ×0.5/×2 квоты клиента
	AlertSent         bool    `json:"alert_sent"`
}

// WarningLevel resolves the override without changing assignment eligibility.
func (b NodeBilling) WarningLevel() int {
	if b.WarningPct > 0 {
		return b.WarningPct
	}
	if b.DefaultWarningPct > 0 {
		return b.DefaultWarningPct
	}
	return DefaultNodeWarning
}

func (s *Store) GetNodeBilling(id string) NodeBilling {
	b, _ := s.ReadNodeBilling(context.Background(), id)
	return b
}

// Use the same single-statement snapshot for the dashboard and billing checks.
const warningColumns = `COALESCE((SELECT value FROM settings WHERE key='node_warning_pct:' || nodes.id
 AND CAST(value AS INTEGER) BETWEEN 1 AND 100 AND CAST(CAST(value AS INTEGER) AS TEXT)=value),0),
 COALESCE((SELECT value FROM settings WHERE key='bal_node_alert_pct' AND CAST(value AS INTEGER) BETWEEN 1 AND 100 AND CAST(CAST(value AS INTEGER) AS TEXT)=value),?)`

func (s *Store) ReadNodeBilling(ctx context.Context, id string) (NodeBilling, error) {
	var b NodeBilling
	var alert int
	err := s.db.QueryRowContext(ctx, `SELECT traffic_limit_gb,traffic_used_bytes,billing_reset_day,billing_period_start,consumption_multiplier,billing_alert_sent,billing_threshold,`+warningColumns+` FROM nodes WHERE id=?`, DefaultNodeWarning, id).
		Scan(&b.LimitGB, &b.UsedBytes, &b.ResetDay, &b.PeriodStart, &b.Multiplier, &alert, &b.Threshold, &b.WarningPct, &b.DefaultWarningPct)
	if err != nil {
		return NodeBilling{}, err
	}
	b.AlertSent = alert > 0
	b.AlertLevel = alert
	if b.ResetDay == 0 {
		b.ResetDay = 1
	}
	if b.Multiplier == 0 {
		b.Multiplier = 1.0
	}
	return b, nil
}

// This single-field write must not resubmit a stale limit, accounting day or counter.
func (s *Store) SetNodeWarning(ctx context.Context, id string, pct int) (int, error) {
	if pct < 0 || pct > 100 {
		return 0, errors.New("invalid warning percentage")
	}
	var saved int
	err := s.db.QueryRowContext(ctx, `INSERT INTO settings(key,value)
 SELECT 'node_warning_pct:' || id, ? FROM nodes WHERE id=?
 ON CONFLICT(key) DO UPDATE SET value=excluded.value RETURNING value`, pct, id).Scan(&saved)
	return saved, err
}

// SetNodeBilling — установить лимит/день сброса/multiplier.
func (s *Store) SetNodeBilling(id string, limitGB, resetDay int, multiplier float64, threshold ...int) error {
	var pct any
	if len(threshold) > 0 {
		if threshold[0] < 1 || threshold[0] > 100 {
			return errors.New("invalid threshold")
		}
		pct = threshold[0]
	}
	if limitGB < 0 || limitGB > 8589934591 {
		return errors.New("invalid limit")
	}
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	if multiplier <= 0 {
		multiplier = 1.0
	}
	var limited bool
	err := s.db.QueryRow(`UPDATE nodes SET billing_alert_sent=CASE WHEN traffic_limit_gb<>? THEN 0 ELSE billing_alert_sent END, billing_threshold=COALESCE(?,billing_threshold),traffic_limit_gb=?, billing_reset_day=?, consumption_multiplier=?, updated_at=strftime('%s','now') WHERE id=? RETURNING (`+providerLimitSQL+`)`,
		limitGB, pct, limitGB, resetDay, multiplier, id).Scan(&limited)
	if err == nil && limited {
		s.RevokeNodeTraffic(id)
	}
	return err
}

// AddNodeTraffic — добавить трафик ноде (дельта из outbound stats).
func (s *Store) AddNodeTraffic(id string, delta int64) error {
	_, err := s.AddNodeTrafficAndCheckLimit(id, delta)
	return err
}

// AddNodeTrafficAndCheckLimit compares both totals against the policy at write time.
func (s *Store) AddNodeTrafficAndCheckLimit(id string, delta int64) (bool, error) {
	if delta <= 0 {
		return false, nil
	}
	var b NodeBilling
	err := s.db.QueryRow(`UPDATE nodes SET traffic_used_bytes=traffic_used_bytes+? WHERE id=?
		RETURNING traffic_used_bytes,traffic_limit_gb,billing_threshold`, delta, id).
		Scan(&b.UsedBytes, &b.LimitGB, &b.Threshold)
	if err != nil || !b.Limited() {
		return false, err
	}
	s.RevokeNodeTraffic(id)
	b.UsedBytes -= delta
	return !b.Limited(), nil
}

// ResetNodeBillingPeriod — сбросить накопленный трафик (новый биллинг-период).
func (s *Store) ResetNodeBillingPeriod(id string, now int64) error {
	_, err := s.db.Exec(`UPDATE nodes SET traffic_used_bytes=0, billing_period_start=?, billing_alert_sent=0 WHERE id=?`, now, id)
	return err
}

const providerLimitSQL = `traffic_limit_gb>0 AND traffic_used_bytes*100.0 >= traffic_limit_gb*1073741824.0*billing_threshold`

// NodeTrafficAllowed checks an already selected endpoint, including pooled connections.
// A failed read must never be treated as an unlimited tariff.
func (s *Store) NodeTrafficAllowed(ctx context.Context, id, host string, port int) bool {
	const q = `SELECT EXISTS(SELECT 1 FROM nodes WHERE id=? AND host=? AND ssh_port=? AND enabled=1 AND health!='provisioning' AND NOT (` + providerLimitSQL + `))`
	var ok bool
	return s.db.QueryRowContext(ctx, q, id, host, port).Scan(&ok) == nil && ok
}

func (b NodeBilling) Limited() bool {
	return b.LimitGB > 0 && b.Threshold > 0 && float64(b.UsedBytes)*100 >= float64(b.LimitGB)*(1<<30)*float64(b.Threshold)
}

// Не переносить отметку в новый период, если во время отправки был сброс.
func (s *Store) SetBillingAlert(id string, b NodeBilling, level int) error {
	_, err := s.db.Exec(`UPDATE nodes SET billing_alert_sent=? WHERE id=? AND billing_period_start=? AND traffic_limit_gb=? AND billing_alert_sent=?`, level, id, b.PeriodStart, b.LimitGB, b.AlertLevel)
	return err
}

// NodesDueForBillingReset — ноды у которых наступил день сброса биллинг-периода.
// Логика: если now перешёл через reset_day текущего месяца относительно period_start.
func (s *Store) NodesDueForBillingReset(now int64) ([]string, error) {
	rows, err := s.db.Query(`SELECT id,billing_reset_day,billing_period_start FROM nodes WHERE traffic_limit_gb>0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	t := time.Unix(now, 0)
	var out []string
	for rows.Next() {
		var id string
		var resetDay int
		var periodStart int64
		if err := rows.Scan(&id, &resetDay, &periodStart); err != nil {
			continue
		}
		if resetDay < 1 || resetDay > 28 {
			resetDay = 1
		}
		// граница периода: reset_day текущего месяца (или следующего если уже прошёл)
		y, m, _ := t.Date()
		boundary := time.Date(y, m, resetDay, 0, 0, 0, 0, t.Location())
		if t.Before(boundary) {
			// текущий день < reset_day → граница была в прошлом месяце
			boundary = boundary.AddDate(0, -1, 0)
		}
		// если period_start раньше границы → пора сбросить
		if periodStart < boundary.Unix() {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// Compare bytes to ceil(budget*pct/100) without overflow or rounding down
// to 28.999... at a boundary such as 29 GiB out of 100 GiB.
func (b NodeBilling) WarningReached() bool {
	if b.LimitGB <= 0 {
		return false
	}
	budget, pct := int64(b.LimitGB)<<30, int64(b.WarningLevel())
	return b.UsedBytes >= (budget/100)*pct+((budget%100)*pct+99)/100
}

// NodeBillingPct — процент использования лимита (0 если без лимита).
func (b NodeBilling) Pct() float64 {
	if b.LimitGB <= 0 {
		return 0
	}
	limitBytes := int64(b.LimitGB) * 1024 * 1024 * 1024
	return float64(b.UsedBytes) * 100 / float64(limitBytes)
}

// A revoked connection must not wait for the next network probe, including
// when the bot is already uploading a file. No database or network polling.
type trafficUser struct{ id string }

func (s *Store) NodeTrafficContext(parent context.Context, id string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	user := &trafficUser{id}
	s.trafficUsers.Store(user, cancel)
	context.AfterFunc(ctx, func() { s.trafficUsers.Delete(user) })
	return ctx, cancel
}

func (s *Store) RevokeNodeTraffic(id string) {
	s.trafficUsers.Range(func(user, stop any) bool {
		if user.(*trafficUser).id == id {
			stop.(context.CancelFunc)()
		}
		return true
	})
}
