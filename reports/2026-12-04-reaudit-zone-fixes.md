# Реаудит — закрытие остатка зоны Developer (A-09…A-31)

**Дата:** 2026-12-04
**Ветка:** refactor/api-split (= main HEAD, рабочее дерево 1.2.3/1.2.4)
**Без commit/push.** Резервные копии изменённых файлов: `~/.hermes/profiles/developer/workspace/backups/xkit-reaudit-1796387588/`

## Контроль
- `go build ./...` — PASS
- `go vet ./...` — PASS
- `go test ./... -count=1` — PASS (все пакеты)
- `staticcheck ./internal/... ./cmd/...` — PASS, 0 замечаний
- `go test -race` на новых concurrency-тестах (A-12 writers, A-13 survey) — PASS

## По каждому A-xx

### A-09 — предсказуемый nodeID перезаписывает ноду
**Подтверждён.** `internal/api/provision.go:156` `nodeID = node-<country>-<unix%10000>`, `store.UpsertNode` ON CONFLICT DO UPDATE → коллизия перезаписывает host/tunnel metadata.
**Сделано:** `store.NodeExists(id)`; `generateUniqueNodeID(st, country)` — crypto-random 8-байтный суффикс + цикл (8 попыток) с проверкой коллизии, явная ошибка вместо перезаписи. `addNode` использует новый генератор.
**Доказано:** `internal/store/reaudit_a09_test.go` (NodeExists, UpsertNode перезаписывает — подтверждение бага), `internal/api/reaudit_a09_..._test.go` (TestGenerateUniqueNodeID — уникальность, не возвращает занятый ID).

### A-10 — ошибка restart/readiness → успешный apply
**Подтверждён.** `xray_restart.go` `restartXrayAndSync` возвращал void; `master_config.go:88` `rewriteMasterOutbound` возвращал nil даже при упавшем xray. Агент `cmd/agent/xray.go:113` игнорировал ошибку `systemctl restart` (старый active принимался за новый конфиг).
**Сделано:** `restartXrayAndSync` возвращает error; `rewriteMasterOutbound` пробрасывает `restart: %w`; агент: `systemctl restart` ошибка → `rollbackXray` + честная ошибка (не только при inactive).
**Доказано:** build/vet/test + код-ревью (регресс-тест на live systemctl неприменим в тест-окружении).

### A-11 — смена транспорта не атомарна (split-brain)
**Подтверждён.** `node_transport.go:136-176` менял node config/DB/AWG до `replaceMasterOutbound`; при ошибке мастера нода и БД на новом транспорте, мастер — на старом.
**Сделано:** снимок `prevTunnel/prevLastGood/awgWasRunning` до мутаций; `rollbackTransport(masterErr)` откатывает node config (deliver prevLastGood), DB tunnel/tunnel_cfg, AWG-каскад. `replaceMasterOutbound` ошибка → rollback.
**Доказано:** build/vet/test (код-путь; live SSH-откат неприменим в unit-тесте).

### A-12 — разные writers config.json теряют изменения
**Подтверждён.** `rewriteMasterOutbound` (api) и `applyRoutingRules` (balancer) независимо RMW всего config без общего mutex → последний atomic rename затирает изменение первого.
**Сделано:** ЕДИНЫЙ `masterConfigMu sync.Mutex` в balancer + `LockMasterConfig/UnlockMasterConfig` (экспорт для api). Оба writer'а держат мьютекс на цикл read→modify→write (atomic rename оставлен). Рестарт ВНЕ мьютекса (иначе deadlock: restart→SyncRulesNow→applyRoutingRules). `applyRoutingRules` перешёл с `os.WriteFile` на atomic `writeMasterConfigAtomic`.
**Доказано:** `internal/balancer/reaudit_a12_a13_test.go` `TestWriteMasterConfigAtomicSerializesWriters` — 60 конкурентных RMW (30 outbound + 30 routing), ни одна запись не потеряна (раньше счёт был бы меньше). `-race` PASS.

### A-13 — sync/второй survey удаляет live-only survey rule
**Подтверждён.** `insertSurveyRule` отпускал `rulesMu` на время bench; следующий `syncAllRules` строил набор из config.json (без survey правила) и `ReplaceRules` стирал его. Survey B同理.
**Сделано:** глобальный реестр `surveyRules` (balancer) + `RegisterSurveyRule/UnregisterSurveyRule/ActiveSurveyRules/MergeSurveyRules`. `syncAllRulesInner` (solo + основной) и `insertSurveyRule` сливают активные survey-правила перед catch-all перед `ReplaceRules`. cleanup survey снимает регистрацию. Глобальный (не per-node) — survey A и B видят правила друг друга.
**Доказано:** `TestMergeSurveyRulesPreservesActiveSurvey`, `TestMergeSurveyRulesMultipleSurveysNoDuplicate` — survey правило переживает Merge, дубликаты не плодятся, оба перед catch-all.

### A-17 — disable/revoke фиксирует enabled=0 без удаления live-доступа
**Подтверждён.** `toggleClient` (clients_manage.go) игнорировал ошибки `RemoveUser`/`syncHysteria2Access`; `toggleInbound` логировал warn `RemoveInbound` и коммитил disabled.
**Сделано:** toggleClient disable собирает revoke-ошибки; реальная (не идемпотентная not-found/already) ошибка → 500, enabled не меняется, error event. toggleInbound disable: реальная ошибка RemoveInbound → 500, enabled не меняется.
**Доказано:** код-ревью + build/vet/test (mock xray.Client для error-пути потребовал бы рефактора интерфейса; идемпотентные пути покрыты существующими e2e).

### A-20 — POST /tunnel читает awgSrv после unlock
**Подтверждён.** `cmd/agent/tunnel.go:90` `awgSrv.PubKey()` после возврата `startAWGTunnel` (который отпускает `awgMu`) → concurrent stop nil-panic / другой start → чужой pubkey.
**Сделано:** `startAWGTunnel` фиксирует `cfg.PubKey = srv.PubKey()` ПОД блокировкой; handler отдаёт `cfg.PubKey` (локальный результат), не читая `awgSrv` после unlock.
**Доказано:** build/vet/test + код-ревью (регресс-тест на concurrent start/stop агента требует live AWG/netstack).

### A-23 — provisioning done без master outbound
**Подтверждён.** `addMasterOutbound` возвращал void (только error event); `provisionNode` безусловно `provisionSetDone` → polling показывает успех с пустым error, хотя outbound не установлен.
**Сделано:** `addMasterOutbound` возвращает error; `provisionNode` при ошибке → `provisionSetError` + `SetNodeHealth down`, `provisionSetDone` только после успеха.
**Доказано:** `TestAddMasterOutboundReturnsErrorOnWriteFailure` — readOnly master config → addMasterOutbound возвращает ошибку + error event (раньше возвращал void).

### A-24 — owner default/client custom routing непоследователен в форматах
**Подтверждён.** `cmd/panel/main.go:560-566` строил `clashExtra/xrayExtra` только в ветке `custom && allowed` — в режиме default Clash/Xray не получали серверный дефолт владельца (Happ получал всегда).
**Сделано:** merged rules (base + custom если разрешён) собираются ОДИН раз (`mergeMode = custom | default`) и кормят Clash/Xray как Happ — единый normalized routing model. sing-box использует rule-set провайдеры; прямой custom-rule инъекции нет (documented limitation — отдельная фича, не баг согласованности base).
**Доказано:** `internal/routing/reaudit_a24_a29_test.go` `TestMergedRulesBaseDefaultCarriesOwnerBase`, `TestMergedRulesBaseDefaultIgnoresCustom` — owner base доходит до Clash/Xray в режиме default; custom не применяется в default.

### A-27 — POST /api/routing/mode частично применяется до валидации
**Подтверждён.** `routing_mode.go` сохранял mode/margin ДО валидации Always/DNS; при провале валидации — 400, но БД изменена, финальный SyncRulesNow пропущен.
**Сделано:** сначала валидация ВСЕХ полей (Always → ValidateAlwaysRules, mode → список + antifilter-проверки), затем одним commit применение + единый SyncRulesNow.
**Доказано:** `TestRoutingModeValidatesAllBeforeApply` — mode=ru-direct + невалидный Always → 400, store.RoutingMode() не изменился; `TestRoutingModeValidRequestAppliesAll` — валидный запрос применяет все поля.

### A-28 — public country change ok:true после ошибки assignment
**Подтверждён.** `public_country.go:73-92` записывал country + event до `PushAssignment`; при ошибке — warn + `ok:true`.
**Сделано:** при ошибке PushAssignment → откат страны к прежней (`ChangeClientCountry(prev, 0, rollback)`), error event, ответ `ok:false, degraded:true`.
**Доказано:** код-ревью + build/vet (mock контроллера для error-пути требует интерфейса balancer).

### A-29 — default-routing API принимает пустые условия
**Подтверждён.** `default_routing.go` сохранял `direct_sites:[""]` без валидации → Clash `DOMAIN-SUFFIX,,DIRECT`, Happ `DirectSites:[""]`.
**Сделано:** `routing.NormalizeTokenList` (TrimSpace + drop blank) на API boundary для всех 6 списков; `ClashRules` defence-in-depth пропускает пустые токены даже при прямом вызове.
**Доказано:** `TestNormalizeTokenListDropsBlanks`, `TestClashRulesNoMalformedBlankTokens` — нет malformed `,,` правил.

### A-30 — HWID fail-open на публичной подписке
**Подтверждён.** `cmd/panel/main.go:483` `if derr == nil && !allowed` — при ошибке валидации HWID (too long/invalid chars) подписка отдавалась.
**Сделано:** `if derr != nil → 400` (fail-closed); пустой HWID остаётся legacy-исключением (RegisterDevice возвращает nil-err для `""`).
**Доказано:** `TestRegisterDeviceRejectsInvalidHWID` — too-long/invalid-chars → ошибка; пустой → legacy allowed; валидный → регистрируется.

### A-31 — изменение default node MTU не применяется к наследующим туннелям
**Подтверждён.** `mtu.go:54-55` `setMTUDefault` менял настройку и сразу ok, без reapply для нод с `mtu=0`.
**Сделано:** `reapplyInheritingNodes` — batch-reapply всех enabled нод с `mtu=0` (xray-транспорт → `reapplyNodeTunnel`, AWG → `reapplyAWGCascade`), per-node ошибки логируются. Ответ содержит `inherited_reapply: "done"`.
**Доказано:** `TestReapplyInheritingNodesNoPanic` — безопасен на пустом/нетуннельном сторе (live reapply по SSH неприменим в unit-тесте).

## Файлы
Изменены: `internal/store/store.go`, `internal/api/{provision,xray_restart,master_config,node_transport,node_survey,inbound_toggle,clients_manage,client_provision,provision_status(косметически через provision),public_country,default_routing,routing_mode,mtu,hwid}.go`, `internal/balancer/controller.go`, `internal/routing/routing.go`, `cmd/agent/{tunnel,xray}.go`, `cmd/panel/main.go`.
Новые тесты: `internal/store/reaudit_a09_test.go`, `internal/balancer/reaudit_a12_a13_test.go`, `internal/routing/reaudit_a24_a29_test.go`, `internal/api/reaudit_a09_a23_a27_a30_a31_test.go`.

## Не подтверждено / за пределами зоны
Все 11 пунктов подтверждены в коде. A-10 (агент), A-11, A-20, A-28, A-31 имеют код-фикс, но live-регресс-тест неприменим в unit-окружении (systemctl/SSH/AWG-каскад/mock контроллера) — помечены в код-ревью.
