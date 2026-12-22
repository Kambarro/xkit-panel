package store

import (
	"errors"
	"time"
)

var ErrRenewalChanged = errors.New("renewal state changed")

// AutoRenew — параметры автопродления клиента (P0 #2, panels-research).
// УРОК (3x-ui clients.mdx / Marzban): домохозяйка не продлевает вручную.
// Режимы: none/daily/weekly/monthly/days. Month-end clamp (31→28/30), DST-safe.
type AutoRenew struct {
	Mode         string `json:"mode"`          // none/daily/weekly/monthly/days
	Days         int    `json:"days"`          // для mode=days
	ResetTraffic bool   `json:"reset_traffic"` // сбрасывать used_bytes при продлении
	LastRenewAt  int64  `json:"last_renew_at"`
}

// GetAutoRenew — параметры автопродления клиента.
func (s *Store) GetAutoRenew(email string) AutoRenew {
	var a AutoRenew
	var reset int
	s.db.QueryRow(`SELECT autorenew_mode,autorenew_days,autorenew_reset_traffic,last_renew_at FROM clients WHERE email=?`, email).
		Scan(&a.Mode, &a.Days, &reset, &a.LastRenewAt)
	a.ResetTraffic = reset == 1
	if a.Mode == "" {
		a.Mode = "none"
	}
	if a.Days == 0 {
		a.Days = 30
	}
	return a
}

// SetAutoRenew — установить параметры автопродления.
func (s *Store) SetAutoRenew(email, mode string, days int, resetTraffic bool) error {
	_, err := s.SetAutoRenewWithReceipt(email, mode, days, resetTraffic)
	return err
}

// SetAutoRenewWithReceipt returns the values written by this request, not a
// separate read that could already reflect another update to the group.
func (s *Store) SetAutoRenewWithReceipt(email, mode string, days int, resetTraffic bool) (AutoRenew, error) {
	reset := 0
	if resetTraffic {
		reset = 1
	}
	if days <= 0 {
		days = 30
	}
	var saved AutoRenew
	err := s.db.QueryRow(`UPDATE clients SET autorenew_mode=?, autorenew_days=?, autorenew_reset_traffic=?, updated_at=strftime('%s','now')
		WHERE email=? RETURNING autorenew_mode,autorenew_days,autorenew_reset_traffic,last_renew_at`, mode, days, reset, email).
		Scan(&saved.Mode, &saved.Days, &saved.ResetTraffic, &saved.LastRenewAt)
	return saved, err
}

// NextRenewTime — вычисляет следующее продление от last_renew_at (или expiry базы).
// УРОК 3x-ui (краевые случаи): monthly с clamp (31 jan → 28 feb), weekly=+7d, daily=+24h.
// Возвращает unix ts следующего продления; 0 если mode=none.
func NextRenewTime(mode string, days int, from int64) int64 {
	if mode == "none" || mode == "" {
		return 0
	}
	t := time.Unix(from, 0)
	switch mode {
	case "daily":
		return t.AddDate(0, 0, 1).Unix()
	case "weekly":
		return t.AddDate(0, 0, 7).Unix()
	case "monthly":
		// clamp: AddDate нормализует (31 jan + 1 month = 3 mar), нужно clamp к концу месяца
		y, m, d := t.Date()
		// первый день следующего месяца
		firstNext := time.Date(y, m+1, 1, t.Hour(), t.Minute(), t.Second(), 0, t.Location())
		// последний день следующего месяца
		lastDay := firstNext.AddDate(0, 1, -1).Day()
		if d > lastDay {
			d = lastDay
		}
		return time.Date(y, m+1, d, t.Hour(), t.Minute(), t.Second(), 0, t.Location()).Unix()
	case "days":
		if days <= 0 {
			days = 30
		}
		return t.AddDate(0, 0, days).Unix()
	}
	return 0
}

// ClientsDueForRenewal — клиенты у которых наступило автопродление.
// Логика: продлеваем КОГДА expiry прошёл (или близок), от last_renew_at/expiry базы.
// Для monthly/weekly/daily: если now >= nextRenew от последнего продления → продлить.
// Возвращает (email, currentExpiry, autorenew).
type RenewalDue struct {
	uuid, subID string
	generation  int64
	Email       string
	Expiry      int64
	Renew       AutoRenew
}

func (s *Store) ClientsDueForRenewal(now int64) ([]RenewalDue, error) {
	rows, err := s.db.Query(`SELECT ` + renewalColumns + ` FROM clients WHERE enabled=1 AND autorenew_mode!='none' AND autorenew_mode!=''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RenewalDue
	for rows.Next() {
		var d RenewalDue
		if err := d.scan(rows); err != nil {
			return nil, err
		}
		// база отсчёта: последнее продление, иначе expiry, иначе now
		base := d.Renew.LastRenewAt
		if base == 0 {
			base = d.Expiry
		}
		if base == 0 {
			base = now
		}
		next := NextRenewTime(d.Renew.Mode, d.Renew.Days, base)
		if next > 0 && now >= next {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// ApplyRenewal — продлевает клиента: expiry = next от базы, last_renew_at=now,
// опционально сброс трафика. Возвращает новый expiry.
// УРОК (live-проверка): catch-up — если база далеко в прошлом (панель лежала/клиент
// был отключён), продлеваем ЦИКЛОМ пока expiry не станет > now (3x-ui catch-up).
// Иначе один шаг от старой базы даёт всё ещё истёкший expiry → клиент отключается.
func (s *Store) ApplyRenewal(email string, now int64) (int64, error) {
	return s.ApplyRenewalWithSample(email, now, nil)
}

const renewalGeneration = `COALESCE((SELECT generation FROM quota_period WHERE quota_period.email=clients.email),0)`
const renewalColumns = `email,uuid,sub_id,expiry,autorenew_mode,autorenew_days,autorenew_reset_traffic,last_renew_at,` + renewalGeneration

func (d *RenewalDue) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&d.Email, &d.uuid, &d.subID, &d.Expiry, &d.Renew.Mode, &d.Renew.Days, &d.Renew.ResetTraffic, &d.Renew.LastRenewAt, &d.generation)
}

func (s *Store) ApplyRenewalWithSample(email string, now int64, sample QuotaSample) (int64, error) {
	var d RenewalDue
	if err := d.scan(s.db.QueryRow(`SELECT `+renewalColumns+` FROM clients WHERE email=?`, email)); err != nil {
		return 0, err
	}
	return s.ApplyDueRenewal(d, now, sample)
}

// ApplyDueRenewal commits only the decision made for this exact client and period.
func (s *Store) ApplyDueRenewal(d RenewalDue, now int64, sample QuotaSample) (int64, error) {
	a, expiry := d.Renew, d.Expiry
	base := a.LastRenewAt
	if base == 0 {
		base = expiry
	}
	if base == 0 {
		base = now
	}
	// catch-up: продлеваем пока не перешагнём now (защита от бесконечного цикла — 1000 итераций)
	newExpiry := base
	for i := 0; i < 1000; i++ {
		next := NextRenewTime(a.Mode, a.Days, newExpiry)
		if next == 0 || next <= newExpiry {
			break
		}
		newExpiry = next
		if newExpiry > now {
			break
		}
	}
	if newExpiry <= base {
		return expiry, nil
	}
	newExpiry = max(expiry, newExpiry) // Never shorten a prepaid term.
	const guard = ` WHERE enabled=1 AND email=? AND uuid=? AND sub_id=? AND expiry=? AND last_renew_at=? AND autorenew_mode=? AND autorenew_days=? AND autorenew_reset_traffic=? AND ` + renewalGeneration + `=?`
	args := []any{newExpiry, now, d.Email, d.uuid, d.subID, expiry, a.LastRenewAt, a.Mode, a.Days, a.ResetTraffic, d.generation}
	const update = `UPDATE clients SET expiry=?,last_renew_at=?,updated_at=unixepoch()`
	if a.ResetTraffic {
		err := s.resetPeriod(d.Email, sample, update+`,used_bytes=0`+guard, args...)
		return newExpiry, err
	}
	res, err := s.db.Exec(update+guard, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return 0, ErrRenewalChanged
	}
	return newExpiry, err
}
