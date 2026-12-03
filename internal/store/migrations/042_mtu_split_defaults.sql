-- 042_mtu_split_defaults.sql — раздельные дефолты MTU по туннелям.
-- Было одно mtu_default на всё; стало mtu_default_client (КЛИЕНТ→МАСТЕР)
-- и mtu_default_node (МАСТЕР→НОДА). Старое значение копируем в оба —
-- у существующих установок поведение не меняется, появляется возможность
-- крутить плечи раздельно. При отсутствии mtu_default оба дефолтятся в 1280 (в коде).
INSERT INTO settings(key,value)
  SELECT 'mtu_default_client', value FROM settings WHERE key='mtu_default'
  ON CONFLICT(key) DO NOTHING;
INSERT INTO settings(key,value)
  SELECT 'mtu_default_node', value FROM settings WHERE key='mtu_default'
  ON CONFLICT(key) DO NOTHING;