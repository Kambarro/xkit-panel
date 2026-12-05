# RB-01…RB-07 — исправления авто-отката самообновления XKIT Panel

Дата: 4 декабря 2026 года. Автор: Developer. Зона: `internal/api/{rollback_watchdog.go,system_update.go,api.go,rollback_watchdog_test.go,rollback_review_test.go,panel_update_async_test.go}`, `cmd/panel/{main.go,web/index.html}`.

## Статус

Все 7 RB контрактов реализованы. 8 reviewer regression tests + 12 существующих авторских тестов PASS под `-race`. Build/vet/staticcheck = 0. Commit/push/deploy не выполнялись.

## Карта кода

`/api/codegraph/search` и `/context` (project=xkit-panel, q=rollback watchdog update / panelUpdateInstall) — 0 matches (индекс старый). Использован source/search fallback. Смотрел цепочку: `system_update.go panelUpdateApply → panelUpdateFetch → panelUpdateInstall(backup/install/watchdog/restart)`, `cmd/panel/main.go CLI --rollback-watchdog + PublishPendingRollback`, `api.go rollback settings + /api/system/panel-update/result`, `index.html loadAutoRollbackSettings/checkPanelUpdateResult/installPanelUpdate`.

## Изменения по RB

### RB-01: Локальный versioned health для watchdog

**Проблема:** Watchdog обращался к фиксированному `http://127.0.0.1:8080/api/health` без auth. Реальный API под `/<secret>/api/` защищён; непрефиксный путь → HTML decoy. Фиксированный listen игнорировал `--listen`.

**Решение:**
- `rollback_watchdog.go`: добавлен `panelHealthPath = "/api/health"` (const), `PanelHealthPath()` (экспорт для main.go).
- `api.go`: добавлен `Server.healthURL string` field + `SetHealthURL()`, `HealthURL()` methods. `LocalHealthHandler()` — public `/api/health` вне секретного префикса: localhost → JSON health, external → 404 decoy (версия не утекает).
- `main.go`: `srv.SetHealthURL("http://" + *listen + api.PanelHealthPath())`. Регистрация `mux.Handle(api.PanelHealthPath(), srv.LocalHealthHandler())` вне prefix, после `/healthz`.
- `system_update.go`: handler использует `s.HealthURL()` вместо const.
- Тест: `TestReviewRollbackProductionHealthRoute` — production mux с prefix/auth/decoy + LocalHealthHandler; `checkPanelHealth` проходит против здоровой панели.

### RB-02: Backup error прерывает install

**Проблема:** При ошибке backup код обнулял `prevPath` и продолжал install+restart с HTTP 200.

**Решение:** При включённой защите ошибка backup → `Status="error"`, event, HTTP 500, return. Install не вызывается, restart не запускается.
- Тест: `TestReviewRollbackBackupFailureBlocksInstall` — HTTP ≥ 400, installCalls=0.

### RB-03: Spawn failure не объявляется успехом

**Проблема:** Handler возвращал HTTP 200 и рестартил даже при ошибке spawn. `spawnRollbackWatchdog` проверял лишь `c.Start()` — fake systemd-run exit 23 возвращал nil.

**Решение:**
- `spawnRollbackWatchdog`: после `c.Start()` ожидает `spawnConfirmTimeout` (300ms), проверяет `c.Wait()` через channel. Exit с ошибкой → error. systemd-run `--scope` exit 0 быстро = success (unit создан). setsid немедленный exit = failure (broken binary).
- Handler: spawn error → `Status="error"`, event, HTTP 500, return. Restart не вызывается.
- Тесты: `TestReviewRollbackSpawnFailureNotSuccess` (HTTP ≥ 400), `TestReviewRollbackLauncherAcknowledgesFailure` (fake systemd-run exit 23 → error).

### RB-04: Restart error обрабатывается, bounded readiness

**Проблема:** `panelUpdateRestartService` отбрасывал ошибку `systemctl restart`. `RunRollbackWatchdog` ставил `Restored=true` и exit 0 без проверки, что панель поднялась.

**Решение:**
- `panelUpdateRestartService` сигнатура изменена на `func(string) error`.
- `RunRollbackWatchdog`: restart error → `Restored=true` в маркере, но `Status="failed"` в результате, exit 1. После restart — bounded readiness check (`checkPanelHealth` с `postRestartReadyTimeout=15s`, без version — подтверждаем liveness восстановленной панели). Health не подтвердился → exit 1.
- Тесты: `TestReviewRollbackRestartFailureNotSuccess` (fake systemctl exit 23 → exit ≠ 0).

### RB-05: Маркер ДО restart, обработка write errors

**Проблема:** Маркер писался ПОСЛЕ `systemctl restart`. Стартующий процесс мог проверить файл до его появления. Ошибки записи игнорировались.

**Решение:** `writeRollbackMarker` вызывается ДО `panelUpdateRestartService`. Ошибка записи отмечается в `marker.Reason`, но не блокирует restore. Долговечный результат (`writeUpdateResult`) пишется отдельно.
- Тест: `TestReviewRollbackMarkerExistsBeforeRestart` — в момент вызова restart hook маркер уже существует.

### RB-06: Долговечный результат отдельно от маркера

**Проблема:** `PublishPendingRollback` удалял единственный маркер. После публикации `panelUpdateResult` отвечал `status=applied`. Failed restore с Restored=false классифицировался как `rolled_back`. Idle выдавался за `applied`.

**Решение:**
- Добавлен `panelRollbackResult` const + `updateResultFile` struct + `writeUpdateResult`/`readUpdateResult`.
- `PublishPendingRollback`: пишет долговечный результат ДО удаления маркера. При ошибке `AddEvent` маркер НЕ удаляется.
- `panelUpdateResult`: 1) долговечный результат, 2) одноразовый маркер (Restored=false → `failed`), 3) update state, 4) idle.
- Server fields `rollbackMarkerPath`/`rollbackResultPath` + `SetRollbackPaths()` — temp paths в тестах (без /var/lib).
- Тест: `TestReviewRollbackResultSurvivesPublish` — после publish status=`rolled_back`.

### RB-07: Единый контракт settings missing/on/off

**Проблема:** Backend default ON (no record → "1"), GET возвращал value="", UI считал OFF. OFF сохранялся как "" — неотличимо от unset.

**Решение:**
- `setSettings`: `auto_rollback_enabled` OFF → "0" (не ""). `expert_mode` OFF → "" (без изменений).
- `getSettings`: для `auto_rollback_enabled` unset → "1" (default ON), нормализация к "1"/"0".
- `index.html`: `saveAutoRollback`/`saveRollbackTimeout` проверяют HTTP success, реверсят toggle при ошибке, выводят server text через `textContent`. `checkPanelUpdateResult` использует `escRB()` для безопасного интерполирования server text в innerHTML. Добавлен `idle` status.
- Тест: `TestReviewRollbackDefaultToggleMatchesBackend` — backend enabled == UI checked.

## Безопасность тестов

- `TestPublishPendingRollbackViaServer`: temp paths через `SetRollbackPaths` (без записи в /var/lib/xkit-panel).
- `TestRollbackDisabledNoBackup`: channel-based restart stub + `t.Cleanup` ждёт goroutine перед восстановлением (без реального systemctl).
- `TestPanelUpdateAsyncStages`: добавлены stubs `panelUpdateBackup`/`panelUpdateSpawnWatchdog` + atomic flag + cleanup wait (безопасность delayed-restart goroutine).
- `TestReviewRollbackResultSurvivesPublish`: temp paths (без /var/lib).
- `TestReviewRollbackMarkerExistsBeforeRestart`: `switchingHealthServer` для post-restart readiness (RB-04).
- Все reviewer tests: без systemd, без /var/lib, без системных restart.

## Команды и exit codes

```bash
# Build + vet + staticcheck
go build ./...                                    # exit 0
go vet ./internal/api ./cmd/panel                 # exit 0
/home/hermes/go/bin/staticcheck ./internal/api ./cmd/panel  # exit 0

# Reviewer regression tests (8) + существующие (12) под -race
go test -race ./internal/api -run '^(TestRollback|TestPublish|TestPanelUpdateResult|TestSetSettingsRollback|TestRunRollbackWatchdog|TestReviewRollback)' -count=1 -v
# → PASS, 20 tests, ~27s

# Исправленные тесты (RB-07/RB-02 side effects)
go test -race ./internal/api -run '^(TestPanelUpdateAsyncStages|TestExpertModeSettingsNormalize)$' -count=1 -v
# → PASS

# Полный ./internal/api -race (единственный FAIL: TestAssignValidation — pre-existing,
# требует /usr/local/etc/xray/config.json, 0 совпадений с RB-кодом)
go test -race ./internal/api -count=1
# → FAIL: TestAssignValidation (pre-existing environment issue)
```

## Файлы

| Файл | Изменение |
|---|---|
| `internal/api/rollback_watchdog.go` | RB-01/03/04/05/06: health path, spawn confirm, restart error+readiness, marker before restart, durable result |
| `internal/api/system_update.go` | RB-01/02/03: dynamic health URL, backup error blocks, spawn error blocks |
| `internal/api/api.go` | RB-01/06/07: Server fields, LocalHealthHandler, settings normalization |
| `internal/api/rollback_watchdog_test.go` | Существующие тесты: сигнатура restart, изоляция, idle≠applied, OFF="0" |
| `internal/api/rollback_review_test.go` | NEW: 8 reviewer regression tests (безопасные) |
| `internal/api/panel_update_async_test.go` | RB-02: stubs backup/spawn + безопасность goroutine |
| `cmd/panel/main.go` | RB-01: SetHealthURL + LocalHealthHandler registration |
| `cmd/panel/web/index.html` | RB-07: HTTP success check, escRB(), idle status |

## Live/systemd ограничения (QA checklist)

- Настоящий `systemd-run --scope` и переживание `systemctl restart` не проверялись (требует стендового systemd).
- Broken NEW binary как watchdog: watchdog запускается через `panelBinPath` — если новый бинарь не исполняется, setsid fallback тоже не запустит watchdog. Нужен архитектурный контракт для independent watchdog binary (отмечено в cross-review, не реализовано).
- Fsync файла/каталога backup не добавлен (crash durability не доказана).
- Подпись и hash-проверка не ослаблены; реальный signed release artifact test — отдельный QA.
- Live rollback и миграции SQLite назад — отдельный QA стенд.
