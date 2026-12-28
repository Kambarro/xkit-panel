package store

import (
	"database/sql"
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
	ResetTraffic bool   `json:"reset_traffic"` // сбрасывать used_bytes по расписанию
	LastRenewAt  int64  `json:"last_renew_at"`
}

type AutoRenewSchedule struct {
	AutoRenew
	Expiry     int64  `json:"expiry"`
	Next       int64  `json:"next_renew"`
	NextAction string `json:"next_action"`
}

const scheduleColumns = `autorenew_mode,autorenew_days,autorenew_reset_traffic,last_renew_at,expiry,enabled`

// Read settings and access together so a concurrent tariff change cannot mix schedules.
func (s *Store) GetAutoRenewSchedule(email string) (AutoRenewSchedule, error) {
	return scanAutoRenewSchedule(s.db.QueryRow(`SELECT `+scheduleColumns+` FROM clients WHERE email=?`, email))
}

func scanAutoRenewSchedule(row *sql.Row) (AutoRenewSchedule, error) {
	var a AutoRenewSchedule
	var enabled bool
	err := row.Scan(&a.Mode, &a.Days, &a.ResetTraffic, &a.LastRenewAt, &a.Expiry, &enabled)
	if a.Mode == "" {
		a.Mode = "none"
	}
	if a.Days == 0 {
		a.Days = 30
	}
	if enabled {
		a.Next, a.NextAction = a.nextAction(a.Expiry)
	}
	return a, err
}

func (s *Store) GetAutoRenew(email string) AutoRenew {
	a, _ := s.GetAutoRenewSchedule(email)
	return a.AutoRenew
}

// SetAutoRenew — установить параметры автопродления.
func (s *Store) SetAutoRenew(email, mode string, days int, resetTraffic bool) error {
	_, err := s.SetAutoRenewWithReceipt(email, mode, days, resetTraffic)
	return err
}

// SetAutoRenewWithReceipt returns the values written by this request, not a
// separate read that could already reflect another update to the group.
func (s *Store) SetAutoRenewWithReceipt(email, mode string, days int, resetTraffic bool) (AutoRenewSchedule, error) {
	reset := 0
	if resetTraffic {
		reset = 1
	}
	if days <= 0 {
		days = 30
	}
	return scanAutoRenewSchedule(s.db.QueryRow(`UPDATE clients SET autorenew_mode=?, autorenew_days=?, autorenew_reset_traffic=?, updated_at=strftime('%s','now')
		WHERE email=? RETURNING `+scheduleColumns, mode, days, reset, email))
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

// NextDue returns the processing boundary, not the expiry after renewal.
func (a AutoRenew) NextDue(expiry int64) int64 {
	next, _ := a.nextAction(expiry)
	return next
}

func (a AutoRenew) nextAction(expiry int64) (int64, string) {
	period := NextRenewTime(a.Mode, a.Days, a.LastRenewAt)
	if period <= a.LastRenewAt {
		return 0, ""
	}
	if a.ResetTraffic && a.LastRenewAt > 0 && (expiry == 0 || period < expiry) {
		return period, "reset"
	}
	if expiry <= 0 {
		return 0, ""
	}
	if a.ResetTraffic && (a.LastRenewAt == 0 || period == expiry) {
		return expiry, "renew_reset"
	}
	return expiry, "renew"
}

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
		if next := d.Renew.NextDue(d.Expiry); next > 0 && now >= next {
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
	// Explicit renewal can start a quota cycle even without a due date.
	base := d.Renew.LastRenewAt
	if base == 0 || (d.Expiry > 0 && d.Expiry <= now) {
		base = d.Expiry
	}
	if base == 0 {
		base = now
	}
	_, next := d.Renew.advance(base, now)
	if next == 0 {
		return d.Expiry, nil
	}
	expiry := d.Expiry
	if expiry > 0 {
		expiry = max(expiry, next)
	}
	return s.commitRenewal(d, expiry, now, d.Renew.ResetTraffic, sample)
}

// A concurrent edit can invalidate a snapshot without cancelling renewal. Only
// reconsider the same enabled subscription and term, never a replacement.
func (s *Store) RefreshDueRenewal(d RenewalDue, now int64) (RenewalDue, error) {
	var fresh RenewalDue
	err := fresh.scan(s.db.QueryRow(`SELECT `+renewalColumns+` FROM clients WHERE enabled=1
		AND email=? AND uuid=? AND sub_id=? AND expiry=? AND last_renew_at=?`,
		d.Email, d.uuid, d.subID, d.Expiry, d.Renew.LastRenewAt))
	if err == sql.ErrNoRows {
		return fresh, ErrRenewalChanged
	}
	if err != nil {
		return fresh, err
	}
	if next := fresh.Renew.NextDue(fresh.Expiry); next == 0 || next > now {
		return fresh, ErrRenewalChanged
	}
	return fresh, nil
}

// Return the two calendar boundaries around now, even after missed ticks.
func (a AutoRenew) advance(base, now int64) (int64, int64) {
	for {
		next := NextRenewTime(a.Mode, a.Days, base)
		if next <= base {
			return base, 0
		}
		if next > now {
			return base, next
		}
		base = next
	}
}

func (s *Store) ApplyDueRenewal(d RenewalDue, now int64, sample QuotaSample) (int64, error) {
	expiry, _, err := s.ApplyDueRenewalWithReceipt(d, now, sample)
	return expiry, err
}

// ApplyDueRenewalWithReceipt returns the resulting expiry and the quota boundary
// actually processed (zero if there was no reset), without a second database read.
func (s *Store) ApplyDueRenewalWithReceipt(d RenewalDue, now int64, sample QuotaSample) (int64, int64, error) {
	a, expiry := d.Renew, d.Expiry
	if next := a.NextDue(expiry); next == 0 || next > now {
		return expiry, 0, nil
	}
	if expiry > 0 && expiry <= now {
		_, expiry = a.advance(expiry, now)
		if expiry == 0 {
			return d.Expiry, 0, nil
		}
	}
	last := now
	if a.ResetTraffic && a.LastRenewAt > 0 {
		last, _ = a.advance(a.LastRenewAt, now)
	}
	var resetAt int64
	if a.ResetTraffic && last != a.LastRenewAt {
		resetAt = last
		last = now // Only the receipt uses the scheduled date; the new quota starts at reset.
	}
	expiry, err := s.commitRenewal(d, expiry, last, resetAt != 0, sample)
	return expiry, resetAt, err
}

func (s *Store) commitRenewal(d RenewalDue, newExpiry, last int64, reset bool, sample QuotaSample) (int64, error) {
	a := d.Renew
	const guard = ` WHERE enabled=1 AND email=? AND uuid=? AND sub_id=? AND expiry=? AND last_renew_at=? AND autorenew_mode=? AND autorenew_days=? AND autorenew_reset_traffic=? AND ` + renewalGeneration + `=?`
	args := []any{newExpiry, last, d.Email, d.uuid, d.subID, d.Expiry, a.LastRenewAt, a.Mode, a.Days, a.ResetTraffic, d.generation}
	const update = `UPDATE clients SET expiry=?,last_renew_at=?,updated_at=unixepoch()`
	if reset {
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
