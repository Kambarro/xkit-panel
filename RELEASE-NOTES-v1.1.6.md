## v1.1.6 — 2026-11-30

Маршрутизация в подписке для INCY.

- INCY получает профиль маршрутизации строкой `incy://routing/onadd/<base64-JSON>` **в теле подписки** (тот же механизм, что у 3x-ui) — при этом все протоколы остаются списком ссылок.
- JSON правил — общий с Happ: `GlobalProxy`, `DirectSites`/`DirectIp`, `ProxySites`/`ProxyIp`, `BlockSites`/`BlockIp`, `DomainStrategy`.
- Дефолт: `RU + microsoft/apple/steam/epicgames/riot` → напрямую; `google-play/github/youtube/telegram` → через ноду; реклама/win-spy/STUN → блок. Меняется в панели (маршрутизация → always-правила), приедет клиенту при следующем обновлении подписки.

Обновление поверх v1.1.5 через интерфейс панели.