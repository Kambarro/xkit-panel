package store

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Единая точка смены страны клиента (решение владельца: страна = ТОЛЬКО
// clients.country, один UUID, базовое per-user правило). Пишут все пути:
// публичный API подписки, TG-бот, админка. Валидация + rate-limit + аудит здесь.

var (
	// ErrCountryRateLimit — слишком частая смена (публичный API/бот).
	ErrCountryRateLimit = errors.New("страну можно менять не чаще раза в 10 секунд")
	// ErrCountryUnavailable — страны нет среди живых (включённых) нод мастера.
	ErrCountryUnavailable = errors.New("страна недоступна на этом мастере")
)

// ChangeClientCountry — нормализация (”/any → any), валидация (канон
// country_codes + включённая нода страны), rate-limit (minIntervalSec>0 →
// не чаще раза в интервал на клиента), запись clients.country/country_code,
// аудит AddEvent. minIntervalSec=0 — админский путь без лимита.
// Горячее переназначение (PushAssignment) — обязанность вызывающего.
func (s *Store) ChangeClientCountry(email, country string, minIntervalSec int, via string) (uint32, error) {
	country = strings.TrimSpace(country)
	if country == "" || strings.EqualFold(country, "any") {
		country = "any"
	}
	var code uint32
	if country != "any" {
		// канон country_codes (QA BUG-1/7) + страна обязана иметь включённую ноду
		code, _ = s.LookupCountryCode(country)
		var nc int
		s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE country=? AND enabled=1`, country).Scan(&nc)
		if code == 0 || nc == 0 {
			return 0, ErrCountryUnavailable
		}
	}
	now := time.Now().Unix()
	if minIntervalSec > 0 {
		var last int64
		s.db.QueryRow(`SELECT country_changed_at FROM clients WHERE email=?`, email).Scan(&last)
		if last > 0 && now-last < int64(minIntervalSec) {
			return 0, ErrCountryRateLimit
		}
	}
	if _, err := s.db.Exec(`UPDATE clients SET country=?, country_code=?, country_changed_at=?, updated_at=? WHERE email=?`,
		country, code, now, now, email); err != nil {
		return 0, err
	}
	s.AddEvent("country_change", "ok", fmt.Sprintf("клиент %s сменил страну выхода → %s (%s)", email, country, via),
		fmt.Sprintf(`{"email":%q,"country":%q,"via":%q}`, email, country, via))
	return code, nil
}

// RestoreClientCountry — откат страны к ранее сохранённому снапшоту БЕЗ проверки
// доступности и без rate-limit. R-12: ChangeClientCountry валидирует, что у
// страны есть включённая нода; при откате это неверно — цель вернуть прежнее
// состояние, даже если страна уже исчезла с мастера (иначе откат молча не
// происходит, а клиент остаётся на новой стране).
//
// country_changed_at НАМЕРЕННО не трогаем (кросс-ревью 2026-12-04,
// informational): откат — не «свежая смена», и сохранённый timestamp не даёт
// немедленно ретраить смену после провала PushAssignment (защита от долбёжки).
func (s *Store) RestoreClientCountry(email, country string, code uint32, via string) error {
	country = strings.TrimSpace(country)
	if country == "" || strings.EqualFold(country, "any") {
		country = "any"
	}
	if country == "any" {
		code = 0
	}
	now := time.Now().Unix()
	if _, err := s.db.Exec(`UPDATE clients SET country=?, country_code=?, updated_at=? WHERE email=?`,
		country, code, now, email); err != nil {
		return err
	}
	s.AddEvent("country_change", "ok", fmt.Sprintf("клиент %s: страна восстановлена → %s (%s)", email, country, via),
		fmt.Sprintf(`{"email":%q,"country":%q,"via":%q,"restore":true}`, email, country, via))
	return nil
}
