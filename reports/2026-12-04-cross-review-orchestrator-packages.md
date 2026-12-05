# Cross-review: пакеты Orchestrator R-01/02/07, R-19/05/06, R-12, R-17/18, R-13 ч.1

Дата: 2026-12-04. Рецензент: Developer (read-only cross-review). Репозиторий `/home/hermes/projects/xkit-panel`, Go 1.27.3.
Без правок, commit/push/stash/SSH/systemctl/внешней сети — не выполнялось. Секреты не читались.
Карта кода `127.0.0.1:9120/api/codegraph` опрошена (projects=xkit-panel; проверены символы `syncHysteria2Access`, `masterConfigMu`).

## Итог

**passed = true** — все 5 пакетов корректны, RED→GREEN доказан тестами под `-race`, дублей логики/гонок/дедлоков, ломающих контракты, нет. Найдены 1 Low и 2 informational замечания (не блокирующие, без repro-багов).

## Методика

- Прочитаны исходники фиксов и тестов всех 5 пакетов + смежные сценарии (`inbound_toggle.go`, `inbound_restore.go`, `master_config.go`, `controller.go`).
- Прогнаны targeted-тесты под `-race -count=1`:

| Пакет | Команда | Результат |
|-------|---------|-----------|
| R-01/02/07 | `go test ./internal/api -run 'TestR01|TestR02|TestR07' -race` | PASS 5.5s |
| R-19/05/06 api | `go test ./internal/api -run 'TestR05|TestR06|TestR19' -race` | PASS 5.0s |
| R-06 balancer | `go test ./internal/balancer -run 'TestR06' -race` | PASS 1.3s |
| R-12 | `go test ./internal/api -run 'TestR12' -race` | PASS 2.2s |
| R-17/18 | `go test ./internal/api -run 'TestR17|TestR18' -race` | PASS 2.4s |
| R-13 | `go test ./internal/subscription ./internal/routing -run 'TestR13' -race` | PASS |
| logx | `go test ./internal/logx -race` | PASS 1.0s |

- Смежные сценарии под `-race` (hy2 toggle enable/disable, rollback транспорта, ensureMasterIPv4DNS при старте, strip legacy при старте, antifilter подписка): `go test ./internal/api -run 'TestHysteria2|TestToggle|TestDelete|TestClient|TestProvision|TestCountry|TestPublicCountry|TestTransport|TestReapply|TestMTU|TestSetNodeMTU|TestAntifilter|TestSubscription|TestXray' -race -skip TestToggleHy2EnabledPersistE2E` — PASS 30.6s.
- `go test ./internal/subscription ./internal/routing ./internal/store ./internal/balancer ./internal/bot ./internal/tunnel -race` — все PASS.
- `go build ./...`, `go vet ./internal/api ./internal/balancer ./internal/bot ./internal/store ./internal/subscription ./internal/routing ./internal/tunnel` — чисто.
- `TestToggleHy2EnabledPersistE2E` роняет `-race` исключительно из-за upstream `github.com/xtls/xray-core/transport/internet/hysteria` hub.go:114 (известный **UP-HY2-01**, не наш код) — исключён из смежного прогона согласно ограничениям.

## Проверенные контракты

**R-01 (hysteria2.go:115-204)** — `syncHysteria2AccessOverrides(ctx, ib, overrides)` единая точка reconcile; `overrides[email]=false` исключает клиента из `clients[]` ДО пересоздания inbound (revoke/disable обгоняют запись БД). `nil` → чистое состояние БД (старые вызовы `syncHysteria2Access` не меняются). Force-enable (`=true`) добавляет клиента, чья строка ещё `enabled=0` — идемпотентно (`newEmails[email]` guard от двойного add). `RevokeClientAccess` (client_provision.go:81) и `toggleClient` (clients_manage.go:79) оба идут через overrides — дубля логики нет.

**R-02 (clients_manage.go:22-28, bot/handlers.go:283-292)** — fail-closed: ошибка `RevokeClientAccess` → событие `error`, HTTP 500 / бот «не удалён», строка `clients` НЕ удаляется. Повторный delete безопасен (revoke идемпотентен; hy2 recreate RemoveInbound+AddInbound; AWG RemovePeer/DeleteAWGPeer идемпотентны). Тест `TestR02DeleteAbortsOnRevokeFailure` отменённым контекстом доказывает, что API=500 и строка жива.

**R-07 (client_provision.go:30-49,113-130)** — при каскаде (`nodeCount>0`) и пустой стране выбирается `defaultCascadeCountry` (alive→priority→id), записывается в `clients.country/country_code`, событие `client_country_default`. Отказ только если ни у одной включённой ноды нет страны. Бот `CreateClient` проходит на каскаде. Дефолтная страна не подменяет явный API-выбор (`createClient` валидирует до записи).

**R-19 (xray_restart.go:29-72)** — цикл из 5 `reconnectXray` попыток; при полном провале — событие `xray_restart/error` и `return fmt.Errorf("xray: gRPC подключение не восстановлено…")`. `SyncRulesNow` только после успешного reconnect. Шов `reconnectXray` (line 27) в проде = `(*xray.Client).Reconnect`, в тесте — мгновенный отказ. Тест `TestR19RestartReportsReconnectFailure` доказывает, что `restartXrayAndSync` возвращает ошибку, а не nil.

**R-05 (node_transport.go:97-143)** — перед применением читается `masterSnap = os.ReadFile(masterConfigPath)`; `rollbackTransport` после отката ноды/БД/AWG записывает snapshot обратно под `balancer.LockMasterConfig()` через `writeMasterConfigAtomic` (line 129-131), рестарт — ВНЕ лока (line 136). Ошибки записи/рестарта и недоступный snapshot — события `node_transport/error` (не глотаются). Текст ошибки caller'а содержит «откат ноды/БД/AWG/конфига мастера выполнен».

**R-06 (ipv4dns.go:38-83, masking.go:155-210, balancer/strip_legacy.go:15-69)** — все три писателя RMW под `balancer.LockMasterConfig`:
- `ensureMasterIPv4DNS` — `Lock/defer Unlock` (line 42-43); вызывается только из `RestoreInbounds` (вне лока) → дедлока нет.
- `patchRealityDestInConfig` — split на `patchRealityDestLocked` (RMW под локом, line 172-174) + рестарт ВНЕ лока (line 167, `restartXrayAndSync` → `SyncRulesNow` → `applyRoutingRules` берёт тот же lock — но первый уже отпущен).
- `StripLegacyCountryRules` — `Lock/defer Unlock` (line 20-21); вызывается из `Controller.Start` (controller.go:89) ДО `syncAllRules` → нет перекрытия.
Атомарная запись — temp→fsync→rename. `masterConfigMu` берётся один раз, не вкладывается (restart всегда вне лока — явно закомментировано в master_config.go:66-69 и controller.go:712-716).

**R-12 (store/country_change.go:63-79, public_country.go:96-127)** — `RestoreClientCountry` отдельная точка для отката: нормализация `""/any`→`any`, запись `clients.country/country_code` БЕЗ проверки доступности и БЕЗ rate-limit, аудит с `"restore":true`. При провале отката `PublicClientCountry` перечитывает клиента из БД и отдаёт **фактическую** страну + текст ошибки (не обещанную). Тест `TestR12CountryRollbackRestoresUnavailableOldCountry` (прежняя нода NL удалена, новая DE лежит) доказывает, что `resp.Country == cl.Country`.

**R-17 (mtu_sync.go:41-48, tunnel.go:62-72)** — перед переприменением проверяется `tunnel.Transport(n.Tunnel).MTUSupported()`; для Hysteria2 (UDP) — пропуск с `mtu/info` (не `mtu/ok`). `Transport.MTUSupported()` (`!= Hysteria2`) — единая точка; `Params.MTUSupported()` делегирует. Событие `mtu/ok` при старте пишется только если конфиг мастера расходится с БД и транспорт поддерживает MTU.

**R-18 (mtu.go:212-232)** — счётчик `successes`; при `successes==0` — `mtu/error`, ответ `{"ok":false,"path_mtu":0,"error":"ни один DF-пинг не прошёл…"}`. `best` больше не инициализируется `MTUMin`-ом как ответ по умолчанию.

**R-13 ч.1 (routing.go:206-240, subscription/formats.go:439-616, antifilter_formats.go:272-361)** — `XrayRules` эмитит proxy-domain и proxy-IP правила с маркером `outboundTag=routing.XrayProxyTag` (`"__xkit_proxy__"`). В `xrayJSONBuild` (formats.go:601-612) маркер заменяется на `balancerTag:"auto-balancer"` (если балансер включён, >1 прокси) либо на `outboundTag:firstTag`. Правила идут после block/direct, но ДО серверного RU-direct (extraRules вставляются первыми в `routing.rules`, formats.go:523-525) — first-match сохраняет выбор клиента над `regexp:.*\.ru$`/`geoip:ru`. В antifilter-инверсии маркер заменяется на alias `proxy-first` (antifilter_formats.go:300-310), карта клонируется (не мутирует extraRules вызывающего). Тесты `TestR13XrayJSONProxyRulesPrecedeRUDirect`, `TestR13BalancerProxyRulesUseBalancerTag`, `TestR13AntifilterXrayProxyRulesUseAlias` закрепляют: proxy-правила есть, идут раньше RU-direct, указывают на реальный тег/балансер/alias, маркер не утекает.

## Замечания

### 1. Low — дубль атомарной записи в одном пакете balancer

`internal/balancer/config_write.go:15 writeConfigAtomic(path, data)` и `internal/balancer/controller.go:729 writeMasterConfigAtomic(cfgPath, data)` — тела функций байт-в-байт идентичны (отличаются только именем параметра `path`/`cfgPath`, проверено `diff`). Оба живут в пакете `balancer`. Отчёт R-06 («Дублирование с `api.writeMasterConfigAtomic` осознанное») упоминает межпакетный дубль api↔balancer, но не упоминает этот внутрипакетный дубль.

Severity: **Low** (maintainability). Не баг — обе функции используются (`writeMasterConfigAtomic` в `applyRoutingRules`/тестах, `writeConfigAtomic` в `strip_legacy.go`) и согласованы. Рекомендация: `strip_legacy.go` должен звать `writeMasterConfigAtomic`, а `config_write.go` — удалить, либо наоборот.

Repro-теста нет (поведение корректно); замечание зафиксировано для будущего cleanup.

### 2. Informational — snapshot config.json мастера читается без лока

`internal/api/node_transport.go:99` — `masterSnap, masterSnapErr := os.ReadFile(masterConfigPath)` выполняется ДО взятия `masterConfigMu` (RMW в `replaceMasterOutbound`/`rewriteMasterOutbound` берёт лок позже). Если между чтением snapshot и фактическим RMW конкурентный писатель (`applyRoutingRules` другого тика) запишет config.json, откат восстановит слегка устаревший snapshot, потеряв изменение конкурента.

Severity: **Informational**. Mitigation: `applyJobsMu` запрещает параллельный `applyTransport` для той же ноды; откат заявлен best-effort в отчёте R-05; тот же паттерн исторически есть для `prevLastGood`. Не новый race, не блокер.

### 3. Informational — RestoreClientCountry не обновляет country_changed_at

`internal/store/country_change.go:63-79` — `RestoreClientCountry` пишет `country/country_code/updated_at`, но НЕ `country_changed_at`. После успешного отката публичный пользователь не может немедленно выбрать другую страну в течение 10с (rate-limit из только что провалившегося `ChangeClientCountry` ещё активен).

Severity: **Informational**. Семантически последовательно («откат ≠ свежая смена»), но стоит явно зафиксировать как намерение.

## Ограничения (известные, не в отчёт)

- `TestAssignValidation` требует `/usr/local/etc/xray/config.json` — не запускался.
- Upstream `UP-HY2-01` (гонка в `xray-core/transport/internet/hysteria` hub.go:114) — не наш код; `TestToggleHy2EnabledPersistE2E` исключён из смежного прогона.
- sing-box custom rules (R-13 ч.2) — отложены владельцем.
- Шов `reconnectXray` — осознанный тестовый (в проде = настоящий gRPC reconnect).

## Файлы

- отчёт: `reports/2026-12-04-cross-review-orchestrator-packages.md` (этот файл).
- правок в исходниках/тестах — нет (read-only).
