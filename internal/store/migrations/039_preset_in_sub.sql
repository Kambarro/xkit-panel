-- 039: старые preset-inbound созданы с in_sub=0 и пропали из подписок.
-- Маркер делает исправление одноразовым: ручное скрытие REALITY не откатывается рестартом.
UPDATE inbounds SET in_sub=1
WHERE enabled=1 AND (tag='vless-reality' OR tag LIKE 'preset-%')
  AND tag<>'tls-dispatcher'
  AND NOT EXISTS (SELECT 1 FROM settings WHERE key='migration_039_preset_in_sub');
INSERT INTO settings(key,value) VALUES('migration_039_preset_in_sub','1')
ON CONFLICT(key) DO NOTHING;
