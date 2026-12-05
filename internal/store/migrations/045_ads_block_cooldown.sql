-- 045_ads_block_cooldown.sql — время последней смены уровня ads-block клиентом.
-- Публичный POST /<subPrefix>/<subId>/ads-block ограничен per-client cooldown
-- (анти-дёрганье 0↔1↔2 → лишние глобальные rebuild). Не связан со
-- country_changed_at (миграция 037) — отдельный таймстемп для ads-block.
-- Атомарный CAS UPDATE использует ads_changed_at в предикате (race-safe).
ALTER TABLE clients ADD COLUMN ads_changed_at INTEGER NOT NULL DEFAULT 0;
