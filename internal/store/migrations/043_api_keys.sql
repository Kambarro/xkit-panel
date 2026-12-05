-- 043_api_keys.sql — scoped read-only API-ключи (задача 1.3.0).
-- Зачем: автоматизации (скрипты/мониторинг) нужен доступ без админ-сессии;
-- read-ключ = только GET/HEAD, full = как админ. Секрет НЕ хранится — только
-- sha256-хеш и префикс xk_<id> для поиска. Создание/отзыв — через админ-сессию.
CREATE TABLE IF NOT EXISTS api_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    key_prefix   TEXT NOT NULL,                 -- xk_<id> (поиск без секрета)
    key_hash     TEXT NOT NULL,                 -- sha256(секрета) hex
    scope        TEXT NOT NULL DEFAULT 'read',  -- 'read' | 'full'
    created_at   INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    last_used_at INTEGER,
    revoked_at   INTEGER,
    created_by   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(key_prefix);
