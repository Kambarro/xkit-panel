package store

import "time"

// ads_block_cas.go — атомарная смена уровня ads-block для публичного API.

// SetAdsBlockCAS — атомарная conditional-запись уровня ads-block: UPDATE только
// если email+sub_id+enabled+ads_block=cur совпадают И cooldown (ads_changed_at)
// истёк. Совпадает с мутацией админки (Store.SetAdsBlock пишет ads_block), но
// добавляет predicate sub_id+enabled+ads_block=cur (старый/переработанный аккаунт
// не мутирует) и per-client cooldown без country_changed_at.
//
// applied=true — запись выполнена. applied=false — cooldown активен ИЛИ строка
// изменилась/отключена (stale); вызывающий различает это по предварительному
// чтению ads_changed_at (429) против прочего (409). minIntervalSec<=0 — без
// cooldown, но CAS на ads_block=cur сохранён (ловит конкурирующую смену).
func (s *Store) SetAdsBlockCAS(email, subID string, cur, level, minIntervalSec int) (bool, error) {
	now := time.Now().Unix()
	cutoff := now - int64(minIntervalSec)
	res, err := s.db.Exec(`UPDATE clients SET ads_block=?, ads_changed_at=?, updated_at=strftime('%s','now')
		WHERE email=? AND sub_id=? AND enabled=1 AND ads_block=? AND (ads_changed_at=0 OR ads_changed_at<=?)`,
		level, now, email, subID, cur, cutoff)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}
