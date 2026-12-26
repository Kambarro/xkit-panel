package store

import (
	"context"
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
	return s.changeCountry(context.Background(), email, country, minIntervalSec, via, 0, nil)
}

// Pointer identity distinguishes even two identical choices in the same second.
type CountryChange struct {
	store          *Store
	previous       Client
	attempted, via string
	Code           uint32
}

// ChangeSubscriptionCountry checks the original subscription and, for the bot, the linked chat.
func (s *Store) ChangeSubscriptionCountry(ctx context.Context, c Client, country string, chat int64) (*CountryChange, error) {
	if c.SubID == "" || chat < 0 {
		return nil, ErrCountryUnavailable
	}
	op := &CountryChange{store: s, previous: c, via: "subscription"}
	if chat > 0 {
		op.via = "bot"
	}
	code, err := s.changeCountry(ctx, c.Email, country, 10, op.via, chat, op)
	if err != nil {
		return nil, err
	}
	op.Code = code
	return op, nil
}

func (s *Store) changeCountry(ctx context.Context, email, country string, minIntervalSec int, via string, chat int64, op *CountryChange) (uint32, error) {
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
	unlock, err := s.LockClientAccess(ctx, email)
	if err != nil {
		return 0, err
	}
	defer unlock()
	now := time.Now().Unix()
	if minIntervalSec > 0 {
		var last int64
		s.db.QueryRow(`SELECT country_changed_at FROM clients WHERE email=?`, email).Scan(&last)
		if last > 0 && now-last < int64(minIntervalSec) {
			return 0, ErrCountryRateLimit
		}
	}
	query := `UPDATE clients SET country=?, country_code=?, country_changed_at=?, updated_at=? WHERE email=?`
	args := []any{country, code, now, now, email}
	if op != nil {
		query += ` AND sub_id=? AND enabled=1 AND country=? AND COALESCE(country_changed_at,0)<=?`
		args = append(args, op.previous.SubID, op.previous.Country, now-int64(minIntervalSec))
		if chat > 0 {
			query += ` AND tg_chat_id=?`
			args = append(args, chat)
		}
	}
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return 0, ErrCountryUnavailable
	}
	if op != nil {
		op.attempted = country
		s.countryOps.Store(email, op)
	} else {
		s.countryOps.Delete(email)
	}
	s.AddEvent("country_change", "ok", fmt.Sprintf("клиент %s сменил страну выхода → %s (%s)", email, country, via),
		fmt.Sprintf(`{"email":%q,"country":%q,"via":%q}`, email, country, via))
	return code, nil
}

func (op *CountryChange) Done() {
	op.store.countryOps.CompareAndDelete(op.previous.Email, op)
}

// Rollback — откат страны к ранее сохранённому снапшоту БЕЗ проверки
// доступности и без rate-limit. R-12: прежняя страна могла исчезнуть с мастера.
// country_changed_at не трогаем: сохраняем cooldown после ошибки PushAssignment.
func (op *CountryChange) Rollback() error {
	s, email := op.store, op.previous.Email
	// Assignment can fail because the caller's context has expired.
	unlock, err := s.LockClientAccess(context.Background(), email)
	if err != nil {
		return err
	}
	defer unlock()
	if !s.countryOps.CompareAndDelete(email, op) {
		return errors.New("сохранён более поздний выбор страны")
	}
	country, code := strings.TrimSpace(op.previous.Country), op.previous.CountryCode
	if country == "" || strings.EqualFold(country, "any") {
		country, code = "any", 0
	}
	now := time.Now().Unix()
	result, err := s.db.Exec(`UPDATE clients SET country=?,country_code=?,updated_at=? WHERE email=? AND sub_id=? AND country=?`, country, code, now, email, op.previous.SubID, op.attempted)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrCountryUnavailable
	}
	via := op.via + "-rollback"
	s.AddEvent("country_change", "ok", fmt.Sprintf("клиент %s: страна восстановлена → %s (%s)", email, country, via),
		fmt.Sprintf(`{"email":%q,"country":%q,"via":%q,"restore":true}`, email, country, via))
	return nil
}
