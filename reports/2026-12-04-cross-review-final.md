# Финальный cross-review R-08/R-09/R-10 + survey-catchall — Developer

Дата: 4 декабря 2026. Reviewer: Developer. Статус: **passed=true**. Файлы READ-ONLY.

## Проверенные пакеты и тесты

| Пакет | Тесты -race | Результат |
|---|---|---|
| `internal/xray` | `TestIsCatchAllRulePolicy` (18 subtests) | PASS |
| `internal/balancer` | `TestR09*` (6), `TestR10*`, `TestRulesMissing` (4 sub), `TestAssignIdempotent`, `TestInsertPerUserBeforeCatchAll`, `TestRebuildRulesNoCatchAll`, `TestIsCatchAllRule` | PASS |
| `internal/api` | `TestSurveyNetworkCatchAllLiveRoute` (2 sub: tcp/udp + port), `TestSurveyRuleInsertBeforeCatchAll`, `TestSurveyCleanupOrdering`, `TestSurveyCandidates`, `TestSurveyReportJSON`, `TestIsCatchAllRule` | PASS |
| `cmd/agent` | R-08 lifecycle/empty-key/concurrency (6 tests, 10x repeats) | PASS (по отчёту Orchestrator; `go test ./cmd/agent` = PASS подтверждено) |

Build/vet/staticcheck по `internal/xray ./internal/balancer ./internal/api ./cmd/agent ./cmd/panel` = 0.

## R-09/R-10 — balancer/xray

### Положительные находки (подтверждены source review)

1. **`assignment_routing.go:13-54` `applyAssignment`** — ordered full `ReplaceRules`. Compensation через `context.WithoutCancel(ctx)` + 5s timeout. DB write (`SetAssignment`) после RPC success. Restore вызывается при RPC error и DB error. Ошибки не скрыты — composite error + `routing/error` event.
2. **`routing_plan.go:63-161` `userRules`** — единая модель выбора canonical base. Proposed assignment evaluated без DB write (append copy). Solo/antifilter modes корректны.
3. **`controller.go:525-564` `RulesMissing`** — tag→target comparison. `TestRoute` probe для `c:` правил (TCP/443). DB/RPC error → `false` (fail-closed, не health assertion).
4. **`controller.go:782-802` `rebuildRules`** — removes old per-user via `isUserRuleTag`, inserts new before first `isCatchAllRule`. Survey/balancers/foreign rules preserved.
5. **`controller.go:806-808` thin wrapper** — `isCatchAllRule` → `xray.IsCatchAllRule(r)`. Pure forwarder, no duplicate logic.
6. **Lock order** — `xray.LockRules()` сериализует Assign/Sync/RulesMissing. Controller.mu НЕ удерживается при gRPC.

### QA point 5 (deadlock rewriteMasterOutbound) — опровержение подтверждено

`master_config.go:70-106`:
```
line 71: balancer.LockMasterConfig()
line 95: writeErr := writeMasterConfigAtomic(...)
line 96: balancer.UnlockMasterConfig()    ← UNLOCK
line 103: s.restartXrayAndSync()           ← restart/sync AFTER unlock
```
`SyncRulesNow` → `applyRoutingRules` → `masterConfigMu` — вызывается ПОСЛЕ освобождения lock на line 96. QA chain не подтверждается. **Согласен с опровержением Orchestrator.**

### Замечания (низкий severity, не блокирующие)

1. **`routing_plan.go:128-134` base selection** — `base := list[0]` затем loop для country match. Если `cl.Country="NL"` и assignment `Country=""`, ни одно условие не совпадает → fallback на `list[0]`. **Severity: Info.** Orchestrator подтвердил: pre-existing behavior, tag кодирует запрошенную страну, не географию fallback-ноды. Не новая регрессия. **Принимаю.**

2. **`controller.go:554` `r.UserEmail[0]` без bounds check** — для `c:` правил `UserEmail` всегда установлен через `add()`. Legacy malformed правило с `c:` tag и пустым UserEmail теоретически может вызвать panic. **Severity: Low.** Defensive `len(r.UserEmail) > 0` check желателен, но не блокирующий — `expected` rules строятся только через `userRules`.

3. **`RulesMissing` TestRoute error → false** — fail-closed bool контракт. False = "unknown/не проверено", НЕ "healthy". **Severity: Info.** Согласен с Orchestrator: нельзя запускать destructive repair из-за недоступного store/RPC. Tri-state diagnostics — отдельное improvement.

## Survey-catchall — общий helper

### Положительные находки

1. **`xray/catchall.go:7-22` `IsCatchAllRule`** — единственная реализация. Port 0-65535 без conditions → true. Network-only без conditions → true. Restricted rules (user/domain/IP/source/port/protocol/attributes/local/vless/process/OS) → false. Полная проверка всех condition fields.
2. **`node_survey.go:483-485` + `controller.go:806-808`** — оба thin wrappers: `return xray.IsCatchAllRule(r)`. No duplicate logic.
3. **`node_survey.go:445` `insertSurveyRule`** — читает `masterConfigPath` (var, не hardcoded literal). Тест переопределяет var → sandbox без host writes.
4. **`survey_catchall_live_test.go`** — real `insertSurveyRule` × 2 (A/B), real Xray `TestRoute` TCP/UDP. Проверяет: outbound tag == "api" (не "direct"), позиция survey перед fallback, сохранение чужого per-user правила, неизменность config файла на диске. **Качественный интеграционный тест.**
5. **`catchall_test.go`** — table-driven: nil/empty/port-all/tcp-udp/tcp-only/udp-only/partial-port/network-with-partial-port + 14 restricted condition variants. Покрывает все edge cases.

### Замечания

Нет реальных замечаний. RED→GREEN подтверждён: native Xray выбирал `direct` для network-only catch-all survey до исправления, после — выбирает target.

## R-08 — cmd/agent/tunnel.go

### Положительные находки

1. **`tunnel.go:118-172` `startAWGTunnel` → `(string, error)`** — pub_key захвачен под `awgMu` (line 153), возвращён как локальный результат (line 171). Handler (line 112) отдаёт `pubKey` (local), `cfg.Port`/`cfg.Iface` (local) — **NO global read после unlock**.
2. **`tunnel.go:154-157` empty key guard** — `pubKey == ""` → `srv.Stop()` ДО `setupAWGTunnelNAT` (line 159), return error. HTTP 500, no `ok=true`. NAT не настраивается.
3. **`tunnel.go:103-112` handler start** — после `startAWGTunnel` return (lock уже освобождён), handler не читает `awgSrv`/`awgCfg`. Только локальные переменные.
4. **`tunnel_test.go:48-76` `awgTestSandbox`** — переопределяет все 4 seams (`newAWGTunnelServer`, `setupAWGTunnelNAT`, `teardownAWGTunnelNAT`, `awgTunnelConfigPath`) + сбрасывает `awgSrv`/`awgCfg` to nil. `t.Cleanup` восстанавливает оригиналы. Temp config path. **Нет host side effects.**
5. **`tunnel.go:163-164`** — `awgSrv = srv; awgCfg = &cfg` под lock. `cfg.PubKey = pubKey` (line 168) обновляет структуру, на которую указывает `awgCfg`. Global config отражает actual key.

### Замечания (низкий severity, не блокирующие)

1. **`tunnel.go:191` `saveAWGConfig` error ignored** — `os.WriteFile(...)` error не проверяется. Если запись не удалась, restore при следующем старте не поднимет туннель. **Severity: Low.** Orchestrator честно признаёт: не исправлено в R-08, crash durability вне scope. Принимаю.

2. **`tunnel.go:205` `restoreAWGTunnel` error → только stderr** — `startAWGTunnel` error печатается в stderr, агент продолжает без туннеля. **Severity: Info.** Может быть намеренным (агент жив, туннель через API), но event/log для мониторинга желателен.

3. **Native AWG TUN/NAT/iptables не протестированы** — только fake-backend lifecycle + real crypto. **Severity: Info (known limit).** Orchestrator честно документирует. Live cascade QA — отдельный шаг.

## QA deleg_c22a0dc0 — 5 пунктов: вердикт

| # | Замечание QA | Вердикт | Обоснование |
|---|---|---|---|
| 1 | Historical country fallback `list[0]` | **Не принимается** | Pre-existing (controller.go frozen snapshot уже выбирал list[0]). Tag кодирует запрошенную страну. Не новая регрессия от refactor. |
| 2 | Catch-all divergence | **Подтверждено, исправлено** | Native Xray RED→GREEN доказан. Общий `IsCatchAllRule` решает. |
| 3 | RulesMissing false при error | **Не принимается** | Bool контракт fail-closed. False = unknown, не health PASS. Destructive repair при недоступном store/RPC небезопасен. |
| 4 | Caller deadline в TestRoute | **Не принимается** | RulesMissing проверяет tag/target ДО TestRoute. Если tag отсутствует → true (drift detected). TestRoute вызывается только когда tag присутствует. Watch даёт 5s context. |
| 5 | Deadlock rewriteMasterOutbound | **Не принимается** | `master_config.go:96` UnlockMasterConfig ДО `:103` restartXrayAndSync. Цепочка QA не подтверждается исходником. |

## Перечень проверок

- ✅ Source review: `assignment_routing.go`, `routing_plan.go`, `balancer.go`, `controller.go`, `xray/client.go`, `xray/catchall.go`, `node_survey.go`, `master_config.go`, `cmd/agent/tunnel.go`
- ✅ Thin wrappers: `controller.go:806` + `node_survey.go:483` → `xray.IsCatchAllRule` (pure forwarders)
- ✅ `catchall_test.go`: 18 subtests PASS (-race)
- ✅ `survey_catchall_live_test.go`: 2 subtests PASS (-race), real Xray TestRoute TCP/UDP
- ✅ R-09 tests: 6 PASS (-race) — lost-reply, DB failure, compensation failure, balancer/survey preservation, catch-all ordering
- ✅ R-10 tests: RulesMissing legal-empty + read-errors PASS (-race)
- ✅ R-08 tests: `go test ./cmd/agent` PASS
- ✅ QA point 5 deadlock: source path verified — Unlock before restart
- ✅ R-08 handler: no global read after unlock (local pubKey/cfg)
- ✅ R-08 test isolation: `awgTestSandbox` overrides all seams, temp paths, cleanup restores

## Ограничения (known, honestly documented)

- SQL input queries не единая транзакция snapshot — Orchestrator признаёт
- DB/file/runtime distributed atomicity не обещана — bounded compensation best-effort
- Native ListRule only tag/target, не predicate — AF conditional проверен ограниченно
- Unknown extraneous live-only rules не реконструировать — config/DB/registry = supported truth
- R-08 native AWG TUN/NAT не поднимались — only fake-backend lifecycle + real crypto
- `saveAWGConfig` ignored write error — not fixed by R-08 (acknowledged)
- Combined `go test -race ./...` на едином дереве — отдельный шаг после merge

## Вердикт

**Cross-review PASSED.** R-08/R-09/R-10 + survey-catchall implementation корректна для заявленных контрактов. QA 5 замечаний: 1 подтверждён и исправлен (#2), 4 не принимаются (обосновано source path). Замечания Developer — non-blocking (Low/Info severity). Общий релиз **НЕ объявляется готовым** — нужен combined full suite + live QA checklist.
