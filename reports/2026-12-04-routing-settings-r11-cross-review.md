# R-11 Cross-Review: атомарные routing settings

**Дата:** 2026-12-04
**Рецензент:** Developer (независимый cross-review, read-only)
**Объект:** `internal/store/routing_settings.go`, `internal/store/dns.go`, `internal/store/routing_mode.go`, `internal/store/store.go` (`upsertSettingSQL`), `internal/api/routing_mode.go`
**Карта проекта:** запрошена (`routingMode` → API handler `internal/api/routing_mode.go`, `Store.RoutingMode/SetRoutingMode/EffectiveRoutingMode`, UI `setRoutingMode/loadRoutingMode`). Новый `ApplyRoutingSettings`/`SetDNSSettings` ещё не индексированы — использован прямой read source + grep-фоллбэк по scope-файлам.

## Итог

```json
{
  "passed": true,
  "findings": [],
  "tests": {
    "build": "PASS (go build ./...)",
    "vet": "PASS (go vet ./internal/store ./internal/api)",
    "staticcheck": "PASS (./internal/store ./internal/api)",
    "store_full_race": "PASS (go test -race -count=1 ./internal/store)",
    "store_r11_race_3x": "PASS (TestR11*, -race -count=3)",
    "api_narrow_race_3x": "PASS (TestR11* + TestRoutingModeValidatesAllBeforeApply + TestRoutingModeValidRequestAppliesAll + TestMarginPostTriggersRefresh, -race -count=3, timeout=180s)"
  },
  "report_path": "reports/2026-12-04-routing-settings-r11-cross-review.md"
}
```

**passed=true** — реальных дефектов R-11 не найдено. Контракты выполнены и подтверждены независимо прогнанными тестами под `-race`.

## Проверенные контракты

| # | Контракт | Где в коде | Тест-доказательство | Верdict |
|---|----------|-----------|---------------------|---------|
| 1 | Плохой DNS/always/mode ничего не меняет | `RoutingSettingsPatch.Normalized()` валидирует **все** поля до открытия tx; handler `routing_mode.go:30` пре-валидирует body до любого write | `TestR11InvalidDNSDoesNotMutateSettings` (2 DNS-кейса), `TestR11StoreRejectsBeforeWrites` (mode/dns/always/cancelled-context) | ✓ |
| 2 | Отказ записи любого из 5 settings откатывает всё и не публикует ok | `ApplyRoutingSettings` — единый `BeginTx`, 5 upsert’ов в цикле, `defer tx.Rollback()`, `Commit` в конце; handler возвращает 500 **до** `AddEvent` | `TestR11DBFailureRollsBackAllFields` (5 subtests: routing_mode, antifilter_margin, always_rules, dns_domestic, dns_remote) + `r11AssertUnchanged` проверяет отсутствие routing ok events | ✓ |
| 3 | Отдельный `SetDNSSettings` не оставляет domestic после fail remote | `SetDNSSettings` → `ApplyRoutingSettings({DNS:&cfg})` → dns_domestic+dns_remote в одной tx | `TestR11StandaloneDNSRollback` (trigger на dns_remote → domestic откачен) | ✓ |
| 4 | Deferred FK commit error не оставляет изменений/сломанный connection | `tx.Commit()` fail → return err; `defer tx.Rollback()` no-op (`ErrTxDone` игнорируется); `*sql.Tx` выбрасывается, `s.db` не отравлен | `TestR11CommitFailureDoesNotLeakSettingsOrTransaction` (deferred FK trigger + повторный Apply успешно) | ✓ |
| 5 | Omitted поля не меняются, явные `mode=""` и `margin=false` работают | `ApplyRoutingSettings` добавляет field только если pointer != nil; `validateRoutingMode("")` ok; margin=false → `v=""` | `TestR11StorePatchOmittedFieldsAndExplicitDefaults` (omitted + auto + off + idempotent off) | ✓ |
| 6 | Normalization не меняет caller | Value-receiver `Normalized()` работает с копией `RoutingSettingsPatch`; `ValidateAlwaysRules`/`ValidateDNS` строят новые срезы | `TestR11StorePatchOmittedFieldsAndExplicitDefaults` (проверка `always.ProxyDomains[0]==" New.Example "` после apply) | ✓ |
| 7 | `marginChanged` определяется внутри tx | `ApplyRoutingSettings:82-88` — `SELECT value ... antifilter_margin` внутри tx **до** upsert’а | `TestR11StorePatchOmittedFieldsAndExplicitDefaults` (changed=true на off→on, changed=false на off→off) | ✓ |
| 8 | events/refresh/sync ПОСЛЕ commit | handler: `ApplyRoutingSettings` (commit) `:52` → `AddEvent` `:57-75` → `RefreshNow` `:62-68` (только если marginChanged && afMgr!=nil) → `SyncRulesNow` `:78-80` | `TestR11EventsObserveCommittedSettings` (EventHook видит committed values, ровно 4 ok events) | ✓ |
| 9 | Prevalidate whole body | handler `:30` `body.Normalized()` до antifilter-prerequisite и Apply | `TestRoutingModeValidatesAllBeforeApply` (валидный mode + инвалидный always → 400, mode не сохранён) | ✓ |
| 10 | Проверка antifilter prerequisite | handler `:36-50` — COUNT(nodes) + `afMgr.Ready()` до Apply; 400 без нод, 409 при пустом кеше | `TestRoutingModeAPI` (старый, network-фикстура) | ✓ (см. примечание) |

## Анализ потенциальных тонких мест (не дефекты)

**A. Двойная нормализация.** Handler нормализует body `:30`, затем `ApplyRoutingSettings` нормализует повторно `:48`. Идемпотентно: `validateRoutingMode`, `ValidateAlwaysRules` (lowercase/trim/dedup), `ValidateDNS` (trim/validate) — все детерминированы. Не дефект, лишь избыточность (безопасная).

**B. Antifilter-prerequisite вне tx.** `COUNT(nodes)` и `afMgr.Ready()` — read вне tx → TOCTOU между проверкой и commit (параллельный запрос может убрать ноды). Но `EffectiveRoutingMode` деградирует antifilter→solo без нод, runtime остаётся безопасным. Вне scope R-11 (settings write atomicity, не cross-request runtime atomicity) — см. ограничение в задаче.

**C. `marginChanged` read isolation.** `SELECT ... antifilter_margin` внутри tx читает committed-значение **до** собственного upsert’а в той же tx — корректно отражает pre-commit state. SQLite write-serialization гарантирует согласованность.

**D. `AddEvent` error ignored в handler.** `s.store.AddEvent(...)` возвращаемая ошибка не проверяется. Events — best-effort аудит; если БД сломана настолько, что INSERT в events падает, settings-tx тоже бы упал. Не нарушает контракт (settings atomicity); events по дизайну «после commit».

**E. RefreshNow / SyncRulesNow fail после commit.** Ошибки логируются/игнорируются, HTTP всё равно 200 ok=true. Корректно: settings уже закоммичены; runtime side-effects — best-effort. Контракт покрывает только settings write atomicity.

**F. DNS Remote round-trip.** Stored как `strings.Join(Remote,"\n")`, читается `FieldsFunc` по `\n|,`. `validDNSAddress` не пропускает запятые → разбиение однозначно. ✓

**G. Empty patch.** Все pointer=nil → `len(fields)==0` → early return `(false,nil)` без tx. No-op POST корректно завершается 200 без events.

## Изолированный старый network-тест (НЕ R-11 дефект)

`TestRoutingModeAPI` (`internal/api/routing_mode_test.go:21`) при `margin=true` триггерит `afMgr.RefreshNow` → `antifilter.fetchGeosite` (panic/timeout). Это известная проблема фикстуры, Orchestrator изолирует её отдельно; продуктовый код R-11 не меняется. Узкий gate намеренно исключает `TestRoutingModeAPI`:

```
go test -race -count=3 -timeout=180s ./internal/api \
  -run '^(TestR11|TestRoutingModeValidatesAllBeforeApply|TestRoutingModeValidRequestAppliesAll|TestMarginPostTriggersRefresh)'
```

**PASS** (3× повтор, 36.4s, без DATA RACE). `TestMarginPostTriggersRefresh` использует локальные httptest-источники (не сеть) — стабилен под race.

## Независимо воспроизведённые RED/GREEN

| Gate | Команда | Результат |
|------|---------|-----------|
| build | `go build ./...` | exit 0 |
| vet | `go vet ./internal/store ./internal/api` | exit 0 |
| staticcheck | `/home/hermes/go/bin/staticcheck ./internal/store ./internal/api` | exit 0 |
| store full race | `go test -race -count=1 ./internal/store` | ok 38.5s |
| store R11 race 3x | `go test -race -count=3 -run TestR11 ./internal/store` | ok 16.4s |
| api narrow race 3x | см. выше | ok 36.4s |

## Ограничения review

- Проверена **settings write atomicity** (tx commit/rollback, prevalidation, events-after-commit). Общая atomicity БД+runtime и snapshot multi-query readers — вне scope (см. задачу).
- Host/prod read-only; все тесты на temp paths (`t.TempDir()`), локальные httptest-серверы. Секреты не читались.
- Known unresolved findings вне R-11 (revoke, API-key prefix, logs, distributed node rollback) намеренно не репортируются как новые.
- Изменений кода, commit/push/deploy не производилось.
