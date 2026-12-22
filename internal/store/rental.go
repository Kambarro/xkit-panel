package store

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// RentalDate — последняя секунда выбранного дня UTC.
func RentalDate(date string) (int64, error) {
	d, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return 0, errors.New("expiry_date: ожидается YYYY-MM-DD")
	}
	return d.Add(24*time.Hour - time.Second).Unix(), nil
}

// RentalExpiry задаёт срок заново, а с префиксом + продлевает действующий.
func RentalExpiry(now time.Time, current int64, value string) (int64, error) {
	if value == "forever" {
		return 0, nil
	}
	if strings.Contains(value, "-") {
		expiry, err := RentalDate(value)
		if err != nil || expiry <= 0 {
			return 0, errors.New("Некорректная дата аренды")
		}
		return expiry, nil
	}
	raw, extend := strings.CutPrefix(value, "+")
	days, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || days < 1 || days > 3650 {
		return 0, errors.New("Укажите 1–3650 дней, +дни, YYYY-MM-DD или forever")
	}
	if extend && current > now.Unix() {
		now = time.Unix(current, 0)
	}
	end := now.UTC().AddDate(0, 0, int(days))
	if end.Year() > 9999 {
		return 0, errors.New("Срок аренды вне диапазона")
	}
	return end.Unix(), nil
}

func RentalDays(now time.Time, expiry int64) int {
	if expiry == 0 {
		return 0
	}
	return int(expiry/86400 - now.Unix()/86400)
}

var ErrRentalChanged = errors.New("срок аренды изменился")

// SaveRental проверяет прежний срок в той же операции, что и запись.
func (s *Store) SaveRental(target, id string, expected, expiry int64) error {
	var res sql.Result
	var err error
	switch {
	case target == "node" && strings.TrimSpace(id) != "":
		res, err = s.db.Exec(`UPDATE nodes SET expiry=? WHERE id=? AND expiry=?`, expiry, id, expected)
	case target == "master" && id == "":
		// До первой записи отсутствие настройки эквивалентно нулю.
		res, err = s.db.Exec(`INSERT INTO settings(key,value)
			SELECT 'master_expiry', ?
			WHERE COALESCE((SELECT value FROM settings WHERE key='master_expiry'), '0') = ?
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, expiry, strconv.FormatInt(expected, 10))
	default:
		return errors.New("неверный объект аренды")
	}
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrRentalChanged
	}
	return nil
}
