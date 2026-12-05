# XKIT Panel — кросс-ревью авто-отката самообновления

Дата: 4 декабря 2026 года. Автор реализации: Developer, `deleg_c5cbc30b`. Проверка: Orchestrator.

## Вердикт

**Авто-откат НЕ принят: 7 подтверждённых проблем (4 High, 3 Medium).** Восемь reviewer regression tests воспроизвели нарушения. Наличие реализации и зелёных авторских unit tests не подтверждает работоспособность обновления под реальным HTTP mux и systemd.

Приложение при этом собирается: `go build ./...` и `go vet ./...` — exit 0; `staticcheck ./internal/api ./cmd/panel` — exit 0. Повторно выполненные 11 выбранных авторских тестов — PASS. Новые reviewer tests под `-race` — exit 1, восемь FAIL по ожидаемым safety assertions; DATA RACE в этом прогоне не обнаружен. Полная suite текущего дерева заново не запускалась; старый полный PASS относится к предыдущему snapshot, а не к этим новым файлам.

## Границы проверки

- Просмотрены `rollback_watchdog.go`, `rollback_watchdog_test.go`, установка в `system_update.go`, настройки и роутер `api.go`, boot/mux в `cmd/panel/main.go`, UI авто-отката, сервис из `install.sh`.
- Карта кода запрошена через `/api/codegraph/search` и `/api/codegraph/context` (`project=xkit-panel`, `q=rollback watchdog update`); оба вернули 0 совпадений. Использован source/search fallback; не утверждается, что новые файлы присутствуют в индексе.
- Код приложения не изменён. Тесты сохранены как `.go.txt` и подключены через Go overlay. В копии `rollback_watchdog.go` заменена ТОЛЬКО константа пути маркера на sandbox внутри `reports/`; сравнение этой единственной подмены описано ниже.
- `systemctl`, установленный бинарь панели, настоящий watchdog и production не запускались. Restart/install в handler tests подменены; проверка ошибки рестарта использует локальный shell stub `systemctl`, возвращающий exit 23. Проверка launcher использует локальный stub `systemd-run`, возвращающий exit 23 и НЕ запускающий панель.
- Health test воспроизводит production-включение APIKeyAuth → cookie auth → StripPrefix и секретный маршрут; catch-all подменён HTML-заглушкой. Полный процесс `main()` не запускался. Непригодность URL дополнительно установлена по настоящим регистрациям маршрутов в `main.go:395–410`.
- `TestRollbackDisabledNoBackup` намеренно не запускался: он не дожидается delayed restart перед восстановлением глобального stub, поэтому изоляция от настоящего systemctl не доказана. Отключение проверено чтением реализации, но новый runtime PASS для этого теста не заявляется.

## Находки

### RB-01 — High: корректно работающая панель не проходит health watchdog

Места: `internal/api/rollback_watchdog.go:39–41,169–195`; `cmd/panel/main.go:395–410`.

Watchdog обращается без cookie/Bearer к фиксированному `http://127.0.0.1:8080/api/health`. Реальный API зарегистрирован по `/<secret>/api/` и защищён авторизацией. Непрефиксный путь попадает в HTML decoy, а не в JSON health. Простой перенос URL под secret без решения авторизации также недостаточен. Фиксированный listen address дополнительно игнорирует `--listen`/`XKIT_LISTEN`.

Репро: `TestReviewRollbackProductionHealthRoute` — у здорового тестового сервера `health: decode: invalid character '<' looking for beginning of value`. Следствие: при реально запущенном watchdog успешное обновление может ошибочно откатываться.

Acceptance: проверка реального доступного локального versioned health с корректным trust/auth контрактом и фактическим listen address; тест через production mux, а не отдельный свободный `/api/health` stub. Не открывать внешний versioned endpoint без отдельного решения по безопасности.

### RB-02 — High: ошибка backup не останавливает установку

Место: `internal/api/system_update.go:348–361`.

При ошибке создания `.prev` код только пишет событие, обнуляет `prevPath`, затем выполняет install и restart с HTTP 200. Включённый авто-откат незаметно превращается в незащищённое обновление.

Репро: `TestReviewRollbackBackupFailureBlocksInstall` — injected backup failure, HTTP 200, installCalls=1.

Acceptance: при включённой защите ошибка backup прерывает замену бинарника; отдельное согласованное владельцем действие необходимо для продолжения без страховки.

### RB-03 — High: запуск watchdog не подтверждён, ошибки не мешают restart

Места: `internal/api/system_update.go:375–392`; `internal/api/rollback_watchdog.go:259–273`.

Handler возвращает HTTP 200 и рестартит панель даже когда spawn вернул ошибку. Сам launcher проверяет лишь `c.Start()`: успешный старт процесса `systemd-run` не подтверждает успешный запуск watchdog. Последующий exit launcher не читается. Поэтому наличие systemd-run в PATH без рабочего systemd/с ошибкой запуска может выглядеть как успех; fallback в этой ветке не выполняется.

Репро:
- `TestReviewRollbackSpawnFailureNotSuccess` — injected spawn error, HTTP 200 и restart.
- `TestReviewRollbackLauncherAcknowledgesFailure` — fake systemd-run завершается exit 23, spawn возвращает nil.

Acceptance: использовать проверенный независимый supervisor и подтверждение готовности watchdog ДО опасного шага; ошибка запуска должна быть обработана без ложного success и с проверяемым восстановлением/отменой. Проверить жизненный цикл на стенде с настоящим systemd. Fallback setsid и переживание restart service в этом ревью не проверены и не считаются принятыми.

### RB-04 — High: неуспешный рестарт после restore объявляется успехом

Места: `internal/api/rollback_watchdog.go:160–162,234–244`.

`panelUpdateRestartService` отбрасывает ошибку `systemctl restart`; `RunRollbackWatchdog` ставит Restored=true и возвращает exit 0 без проверки, что восстановленная панель поднялась. Restored доказывает лишь успешный вызов restore, а не восстановление сервиса.

Репро: `TestReviewRollbackRestartFailureNotSuccess` — fake systemctl exit 23; watchdog exit 0.

Acceptance: restart возвращает error, неуспех сохраняется в итоговом результате, после восстановления выполняется bounded readiness-check. Не обещать успешное восстановление при неработающем сервисе.

### RB-05 — Medium: маркер пишется после restart, стартующий процесс может его пропустить

Места: `internal/api/rollback_watchdog.go:241–243,308–319`; `cmd/panel/main.go:123–126`.

PublishPendingRollback вызывается при старте один раз, но watchdog создаёт маркер только ПОСЛЕ `systemctl restart`. Стартующий процесс может проверить файл до его появления; событие не публикуется до следующего старта. Это гонка порядка, а не утверждение, что пропуск неизбежен на каждом запуске. Ошибки записи маркера также игнорируются.

Репро: `TestReviewRollbackMarkerExistsBeforeRestart` — в момент вызова restart hook файл отсутствует.

Acceptance: долговечная запись состояния ДО restart, обработка ошибки записи, затем фиксирование фактического результата рестарта/health без потери события.

### RB-06 — Medium: после публикации события endpoint забывает об откате

Места: `internal/api/rollback_watchdog.go:308–340`.

PublishPendingRollback удаляет единственный маркер, а panelUpdateResult читает только его и volatile update state. После публикации и удаления файла новый Server отвечает `status=applied` вместо `rolled_back`. Аналогично нет различения «обновления не было» и «применено»; failed restore с существующим маркером также классифицируется как rolled_back, хотя Restored=false.

Репро: `TestReviewRollbackResultSurvivesPublish` — записан synthetic rollback marker → настоящий PublishPendingRollback → настоящий result handler → `status=applied`.

Acceptance: хранить итог update attempt независимо от одноразовой доставки события; учитывать restored/error/target/previous version и сохранять результат при рестарте. Не удалять единственное доказательство при неуспешном AddEvent.

### RB-07 — Medium: UI показывает защиту выключенной при backend default ON

Места: `internal/api/rollback_watchdog.go:74–87`; `internal/api/api.go:602–608`; `cmd/panel/web/index.html:2019–2026`.

При отсутствии настройки backend читает default="1" и включает защиту, GET settings возвращает value="", JS считает это OFF. Пользователь видит состояние, отличное от исполняемого. Явное OFF сохраняется как та же пустая строка, поэтому фронт не может отличить отсутствие записи от выключения по нынешнему ответу.

Репро: `TestReviewRollbackDefaultToggleMatchesBackend` — backend enabled=true, UI checked=false, GET value="". В тесте выполнено точное JS-условие, не визуальная браузерная проверка.

Acceptance: единый нормализованный контракт settings с effective value/default, проверка missing/on/off в UI и backend.

## Что ещё не доказано

- Переживание watchdog настоящего `systemctl restart`, ошибки транзиентного unit и гонка старта, fallback setsid.
- Возможность watchdog запускаться независимо от НОВОГО бинаря: сейчас запускается уже заменённый `/usr/local/bin/xkit-panel`. Если он не способен исполниться/обработать флаг, его собственный watchdog не спасает. Нужен отдельный архитектурный контракт; здесь только source review, не broken-binary стенд.
- Фактическое UI-отображение, обновление со старой установленной версии без watchdog/PublishPendingRollback, live rollback и миграции SQLite назад.
- Износ/сбой питания: backup использует rename, но не выполняет fsync файла/каталога; fixed `.tmp` и предварительные проверки не доказывают crash durability. Без стендового crash test это ограничение, не доказанная потеря данных.
- Подпись и hash-проверка остались до ready; эта проверка не заменяет тестирование подписанного release artifact и реального обновления.

## Доказательства

Папка `reports/2026-12-04-followup-review/rollback-review/`:
- `reviewer_test.go.txt` — 8 reviewer safety tests.
- `watchdog-sandbox.go.txt` — исходник watchdog с единственной подменой константы пути маркера.
- `overlay.json` — подключение тестов и sandbox-пути без правки приложения.
- `review-tests.log` — первоначальные 7 репро (до добавления launcher-теста).
- `review-tests-race.log` — все 8 репро под -race, ожидаемый exit 1.
- `review-result.json` — вычисленные failed count/names и SHA-256 исходных файлов.
- `gates.json`, `build.log`, `vet.log`, `staticcheck.log`, `existing-targeted-tests.log` — команды и реальные exit codes, 11 author tests PASS.

Команда повторного reviewer-прогона (ожидается RED до исправлений):

```bash
cd /home/hermes/projects/xkit-panel
go test -race -overlay=reports/2026-12-04-followup-review/rollback-review/overlay.json ./internal/api -run '^TestReviewRollback' -count=1 -v
```

Исправления приложения, commit, push, deploy и изменения мастера в рамках этой проверки НЕ выполнялись. Этот отчёт дополняет прежние R-01…R-19, но не объявляет подтверждёнными все сырые SEC-01…SEC-25 из независимого QA: их необходимо проверять отдельно, не складывая количества автоматически.
