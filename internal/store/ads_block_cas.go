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
	return s.setAdsCAS(email, subID, cur, level, minIntervalSec, 0)
}
func (s *Store) SetLinkedAdsBlock(email, subID string, cur, level int, chat int64) (bool, error) {
	if chat <= 0 || subID == "" || level < 0 || level > 2 {
		return false, nil
	}
	return s.setAdsCAS(email, subID, cur, level, 10, chat)
}
func (s *Store) setAdsCAS(email, subID string, cur, level, minIntervalSec int, chat int64) (bool, error) {
	now := time.Now().Unix()
	cutoff := now - int64(minIntervalSec)
	res, err := s.db.Exec(`UPDATE clients SET ads_block=?, ads_changed_at=?, updated_at=strftime('%s','now')
		WHERE email=? AND sub_id=? AND enabled=1 AND ads_block=? AND (?=0 OR tg_chat_id=?) AND (ads_changed_at=0 OR ads_changed_at<=?)`,
		level, now, email, subID, cur, chat, chat, cutoff)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}
