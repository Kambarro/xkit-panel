# R-11 — атомарное сохранение routing settings

Дата: 4 декабря 2026. Автор: Orchestrator.

## Результат реализации

- HTTP `POST /api/routing/mode` сначала валидирует весь payload (mode, always, DNS) через `store.RoutingSettingsPatch.Normalized`, без записи в БД. Проверки наличия нод и готовности antifilter сохранены; ошибка чтения prerequisites возвращается как 500, а не трактуется как отсутствие нод.
- `Store.ApplyRoutingSettings(ctx, patch)` записывает только переданные поля одной SQL-транзакцией. Для всех записей переиспользован SQL `upsertSettingSQL` из `Store.SetSetting`; валидация mode также одна, `validateRoutingMode`.
- Изменение margin вычисляется внутри транзакции. Успешные events, margin refresh и master rules sync вызываются только после успешного commit. Ошибки БД возвращают 500; ошибки валидации — 400.
- `SetDNSSettings` переиспользует тот же transactional writer: отказ записи remote DNS больше не оставляет изменённый domestic DNS.
- Указатели сохраняют patch-семантику: отсутствующие/null поля не меняют соответствующие settings; явные `mode:""` и `margin:false` применяются. Нормализация не изменяет данные вызывающего.

## Карта проекта и область изменения

Карта `127.0.0.1:9120/api/codegraph/{search,context}?project=xkit-panel&q=routingMode` вернула API handler/роуты, Store.RoutingMode/SetRoutingMode/EffectiveRoutingMode, UI `loadRoutingMode`/`setRoutingMode`, существующие API/store tests. Индекс частично устарел (упоминает удалённый ensureRoutingModeRules, пока не содержит SetDNSSettings/новый Apply); дополнительно проверены реальные исходники и вызовы. UI/роуты/схема БД не изменялись, зависимости не добавлялись.

Продуктовые файлы:
- `internal/api/routing_mode.go`;
- `internal/store/routing_settings.go` (новый);
- `internal/store/routing_mode.go`, `dns.go`, `store.go`.

Тесты:
- `internal/api/routing_mode_atomic_test.go`, `routing_mode_db_failure_test.go`;
- `internal/store/routing_settings_test.go`, `routing_settings_commit_test.go`;
- `internal/api/routing_mode_test.go`: только изоляция сети существующей фикстуры.

## RED → GREEN и проверки

Артефакты: `reports/2026-12-04-routing-settings-r11/`.

1. `dns-red.log`: исходный API с невалидным domestic/remote DNS уже менял mode/margin/always и публиковал успех. `dns-green.log`: полная предварительная DNS-валидация устранила это поведение.
2. `db-red.log`: инъекция SQLite trigger failure на каждом settings key доказала частичный commit старого API; EventHook видел промежуточные значения. `atomic-green.log`: единая транзакция устранила оба дефекта.
3. `dns-setter-red.log`: старый отдельный SetDNSSettings оставлял новый domestic при провале remote. После перевода на общий writer — PASS.
4. `commit-probe.log`: deferred foreign-key failure именно при COMMIT не оставляет нового mode или незакрытой транзакции; следующий запрос проходит.
5. Store tests проверяют omitted поля, explicit defaults, normalization без мутации caller, invalid mode/always/DNS, cancelled context, marginChanged/no-change.
6. `go build ./...` — PASS. `go vet` и `staticcheck` store/api — PASS. Полный store suite: 38 top-level tests, обычный запуск и `-race` — PASS.
7. API focused suite (`TestR11*`, `TestRoutingMode*`, `TestMarginPostTriggersRefresh`) под `-race -count=3` — PASS, 21 top-level PASS (`api-race-offline.log`). Старый сетевой запуск с общим timeout 90s остановился во внешнем geosite download, без DATA RACE (`api-race.log`). У самого TestRoutingModeAPI теперь local failing DialContext: это проверка settings, не доступности внешних источников. Успешный margin refresh по-прежнему проверяется отдельным `TestMarginPostTriggersRefresh` с httptest-источниками.
8. Оригинальный reviewer repro `TestReviewRoutingInvalidDNSIsAtomic` повторно подключён через Go overlay к текущему дереву — PASS (`remaining-repros.json`).

## Независимое review и общий gate

- Developer: `deleg_fae5eb17`, независимый R11 cross-review — **PASS**, findings=[]; отчёт проверен координатором: `reports/2026-12-04-routing-settings-r11-cross-review.md`. Рецензент самостоятельно выполнил build/vet/staticcheck, полный store race и узкие store/API R11 race-повторы. Сопоставлено с собственными логами Orchestrator; **R11 принят в рамках settings write atomicity**. Уточнение к рассуждению D рецензента: ошибка INSERT в events возможна и после успешного settings commit; аудит остаётся best-effort, гарантированной доставки событий мы не обещаем. Старый TestRoutingModeAPI уже изолирован от сети и прошёл собственный API race×3 координатора; упоминание ожидающейся изоляции в review устарело.
- Общие `vet` и `staticcheck ./...` — PASS. Обычный `go test ./...` — FAIL только `TestAssignValidation`: тест зависит от отсутствующего `/usr/local/etc/xray/config.json`. Не создавали файл на хосте и не отключали тест. Это известная к этому моменту проблема неизолированной фикстуры; точное происхождение до всей серии правок этим запуском не устанавливается.
- `go test -race ./...` — FAIL: тот же TestAssignValidation плюс **реальный DATA RACE внутри закреплённого Xray Hysteria2**, замеченный в TestToggleHy2EnabledPersistE2E. В `transport/internet/hysteria/conn.go:194` clean() читает `m.closed` без lock, в `:234` run() пишет под lock; обе goroutine запускаются в `hub.go:99–100`. Проверено по свежему race stack и исходникам выбранного модуля; это не просто сетевой флейк и не дефект R11 transaction writer. Отдельная находка dependency **UP-HY2-01**; сторонний модуль не правился.
- Все R11 и RB reviewer/существующие rollback тесты в обоих общих запусках PASS. Общие suite остаются красными, поэтому полный PASS не объявляется. Команды, коды возврата и имена failures — `combined-gates.json`, полные логи — `combined-tests.log`, `combined-race.log`.
- Предыдущий независимый cross-review R08/R09/R10 и survey/catch-all принят в `reports/2026-12-04-cross-review-final.md` (source review и повторные локальные gates). Авто-откат: исправления RB01…RB07 сверены по исходникам, соответствующие regression и существующие rollback tests прошли на совмещённом дереве, включая `-race`. Проверка настоящего systemd/watchdog на стенде остаётся отдельной.

## Повторная сверка оставшихся ошибок

Это не новые исправления. В текущем дереве Orchestrator через read-only Go overlay повторно воспроизвёл:
- R01: Hysteria2 user остаётся в живом in-process Xray после delete и disable;
- R02: при failed VLESS revoke API возвращает 200, удаляет DB client, runtime user остаётся;
- R03: full Bearer с реальным secret-prefix проходит GET/DELETE key management (создание ключа этим тестом не заявляется);
- R04: synthetic agent token попадает в panel.log через SQL error/args; утечка на мастере не утверждается;
- R07: бот не создаёт клиента на cascade master без country;
- R12: ответ public-country сообщает NL, в SQLite остаётся DE после неудачного rollback;
- R15: events search выполняется после пагинации, total не соответствует фильтру;
- R16: extreme offset приводит к slice panic обработчика логов, а не доказанному падению процесса.

Детали и точные assertions — `remaining-repros.json/.log`. Два теста Hysteria соответствуют одной находке R01. R11 в том же запуске PASS. Отдельно R14 повторно подтверждён `-race` после настоящего NewServer (прямой concurrent вызов limiter method, не HTTP-level тест); `current-limiter-race.log`, overlay и исходник сохранены.

QA `deleg_9965627e` сверяет весь прежний реестр R01…R19; итоговый inventory ожидается. Приоритет уже подтверждённых проблем: отзыв доступа R01/R02; затем key-management R03 + limiter R14; отдельно redaction R04. Пересекающиеся API/service/constructor файлы не отдавать двум writers одновременно. Новые продуктовые исправления по этой сверке не начинались.

## Ограничения

Это атомарность записи settings в SQLite, не распределённая транзакция БД + Xray + antifilter assets. Ошибки последующего refresh/sync не откатывают committed settings; прежний best-effort контракт не расширялся. Несколько последовательных запросов чтения разных settings не стали единым snapshot. Нет обещания, что чтение event через EventHook в конкурентном запросе покажет именно его snapshot.

UI в браузере, production restart/SSH, реальный watchdog/systemd, AWG TUN/NAT, клиентский трафик на мастере не проверялись. На мастер ничего не записывалось. Commit/push/deploy не выполнялись. Общий релиз не объявляется готовым: остаются воспроизведённые аудиторские ошибки.

## Уроки проверки

Проверять отдельными failure injections все записи и COMMIT, а не только плохой input. EventHook/readback должен видеть целиком committed состояние. Отдельные multi-key setters также должны использовать transaction writer. Хранить reviewer RED overlays отдельно от обычного suite: зелёные штатные тесты не закрывают доказанный новый repro. Не путать зависший внешний download в settings test с гонкой/регрессией транзакций; изолировать сеть, сохранив отдельный тест успешного refresh.
