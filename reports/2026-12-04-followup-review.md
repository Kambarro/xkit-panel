# XKIT Panel — повторное ревью последних правок Orchestrator-ом

Дата: 4 декабря 2026 года. Режим: аудит без исправления рабочего кода, без commit/push/deploy.

## Вердикт

**К релизу не готово. Подтверждено 19 находок: 1 Critical, 11 High, 7 Medium.** Часть — новые регрессии, часть — неполностью закрытые пункты прошлого реаудита. Предыдущие заявления о полном закрытии аудита были преждевременными. Это относится также к собственным фиксами Orchestrator: A-15, A-16 и границам A-12.

Существующие тесты проходят, но специально добавленные reviewer regression tests обнаруживают реальные failure-path нарушения. Зелёная сборка не является доказательством корректности отказных веток.

## Границы и воспроизводимость

- Исходное рабочее репо: `/home/hermes/projects/xkit-panel`, HEAD `710a57b83fc89aff7d4c6052d05eb4673526b770` + незакоммиченные правки.
- Зафиксирован snapshot `/home/hermes/.hermes/cache/scratch/xkit-review-20261204T133432Z` в 13:34:32 UTC (16:34:32 МСК). SHA-256 каждого файла: `2026-12-04-followup-review/snapshot-manifest.json`; после прогонов исходные файлы snapshot совпали с manifest.
- Reviewer-тесты созданы в отдельной копии `/home/hermes/.hermes/cache/scratch/xkit-review-repro-20261204T133432Z`; приложение в рабочем репозитории не правилось. Сохранены в `2026-12-04-followup-review/repro/` как `.go.txt`, чтобы не менять сборку проекта.
- Developer параллельно завершает auto-rollback. Системы самообновления и их промежуточный код **не принимаются этим отчётом**. После snapshot менялись `internal/api/api.go` и `cmd/panel/web/index.html` в его зоне.
- Карта кода запрошена для masterConfig/APIKeyAuth/ProvisionClientAccess. Последние два не найдены в индексе, masterConfig дал только два старых test helper — индекс недостаточно актуален. Использован source/diff/search fallback, а не утверждение о полной карте.
- Никаких SSH, systemctl на настоящем хосте, TUN/NAT, внешних сообщений или публикаций. Сценарии транспорта выполнялись со stub SSH/systemctl; users/routing — с настоящим in-process Xray на loopback. Токен в leak-тесте искусственный, не из secrets.

## Реальные проверочные шлюзы исходного snapshot

- `go build ./...` — exit **0**, 10.43 с.
- `go vet ./...` — exit **0**, 2.15 с.
- `/home/hermes/go/bin/staticcheck ./...` — exit **0**, 10.46 с.
- `go test -json ./... -count=1` — exit **0**, 76.32 с.
- `go test -race -json ./... -count=1` — exit **0**, 265.89 с.
- `go mod verify` — exit 0; `go mod tidy -diff` — exit 0, diff нет.
- `bash -n install.sh uninstall.sh sign-release.sh` — exit 0.
- `git diff --check` в рабочем repo — exit 0 на прочитанном дереве; оба непустых inline-script блока UI проходят `node --check`.
- Exit codes сняты напрямую через subprocess, НЕ через `head/tail/grep` pipeline.
- Полный `-race` на существующей suite прошёл в этом snapshot. Это не опровергает исторический A-26 и не покрывает новый limiter race, который отсутствует в существующей suite.
- Отдельный `go test -race ./internal/api -run ^TestReviewLazyLimiterConcurrency$ -count=1 -v` — exit 1, DATA RACE (R-14).

## Подтверждённые находки

### R-01 — Critical: Hysteria2-доступ остаётся после delete и disable
Связь: **A-04/A-17**. Места: `internal/api/client_provision.go:62-69; internal/api/clients_manage.go:21-27,72-78,109; internal/api/hysteria2.go:138-164`.

**Доказательство:** Два теста с живым in-process Xray: delete возвращает 200 и удаляет клиента из SQLite; disable возвращает 200 и ставит enabled=0; GetInboundUsers в обоих случаях всё ещё возвращает клиента.
**Причина:** Revoke/disable пересобирает hy2 из EnabledClients ДО удаления/выключения строки — исключаемый клиент снова попадает в clients[].
**Исправление/acceptance:** Согласовать desired state и rebuild: явное исключение клиента/транзакционный сервис отзыва, проверка фактического live user set; не оставлять ложный успех.
**Reviewer tests:** `TestReviewHysteriaDeleteActuallyRevokes`, `TestReviewHysteriaDisableActuallyRevokes`.

### R-02 — High: delete API/бот игнорируют реальный провал revoke
Связь: **A-04/A-17**. Места: `internal/api/clients_manage.go:21-40; internal/bot/handlers.go:281-295; internal/balancer/controller.go:504-521`.

**Доказательство:** На живом VLESS передан отменённый request context: RemoveUser проваливается; API возвращает 200, строка удалена, GetInboundUsers подтверждает прежнего пользователя.
**Причина:** После ошибки service выполняются DELETE и success. Также controller.disableClient логирует RemoveUser error, но коммитит enabled=0; bot delete продолжает после ошибки hook.
**Исправление/acceptance:** Fail-closed либо durable revoke_pending с retry; общий service для API/бота/enforce, без уничтожения единственного учёта действующих credentials.
**Reviewer tests:** `TestReviewDeleteAbortOnRevokeFailure`.

### R-03 — High: Bearer может управлять ключами через реальный секретный префикс
Связь: **new API keys**. Места: `cmd/panel/main.go:392-397; internal/api/apikeys.go:194-198,367-399`.

**Доказательство:** Воспроизведено точное включение APIKeyAuth(... StripPrefix("/hidden", Router())): full Bearer без cookie получает GET /hidden/api/apikeys = 200 и DELETE /hidden/api/apikeys/{id} = 200 вместо 403.
**Причина:** Проверка /api/apikeys выполняется ДО StripPrefix и видит /hidden/api/apikeys; revoke/list не требуют cookie самостоятельно. POST create дополнительно проверяет auth.User — его обход НЕ утверждается.
**Исправление/acceptance:** Сравнивать канонический путь внутри router либо отдельный cookie-only subrouter; тестировать production mux с префиксом.
**Reviewer tests:** `TestReviewPrefixedKeyManagement`.

### R-04 — High: Санитайзер не предотвращает попадание токенов в лог
Связь: **new logx/B+C + execLogged**. Места: `internal/logx/logx.go:33,180-189; internal/api/db_exec.go:14-18; internal/api/node_agent.go:59; cmd/panel/main.go:288,666`.

**Доказательство:** Искусственная ошибка SQLite в реальном execLogged(UPDATE nodes SET agent_token=?, SYNTHETIC_...) записывает synthetic token в panel.log. Файл затем доступен через logs/download, в том числе read-ключу.
**Причина:** log.Printf форматирует args в msg, а санитайзер маскирует только значения атрибутов по ТОЧНОМУ имени. agent_token/privateKey и содержимое err/msg не защищены. Первый admin password и секретный путь также передаются форматированной строкой после InitFile.
**Исправление/acceptance:** Не логировать SQL args/секретные URL/пароли в msg; безопасная типизированная лог-модель, маскирование составных ключей и ошибок; позитивные leak-тесты реальных call sites. Не утверждать, что утечка произошла на мастере — это локальное воспроизведение на synthetic token.
**Reviewer tests:** `TestReviewExecLoggedDoesNotLeakToken`.

### R-05 — High: Откат смены транспорта оставляет мастер на новом конфиге
Связь: **A-11**. Места: `internal/api/node_transport.go:103-119,168-205; internal/api/master_config.go:95-105`.

**Доказательство:** Настоящий applyTransport со stub SSH/systemctl: запись master outbound проходит, restart искусственно падает; возвращается «откат ... выполнен», но файл мастера остаётся НОВЫМ, хотя node/DB возвращаются назад.
**Причина:** Снимка/восстановления master outbound нет. Ошибки readback/verify/DB до replaceMasterOutbound также возвращаются без rollback уже изменённой ноды; ошибки самого rollback игнорируются.
**Исправление/acceptance:** Полный transaction/saga обеих сторон с проверяемыми compensation, снимком master, rollback на всех post-mutation ошибках; не обещать выполненный откат при неудаче.
**Reviewer tests:** `TestReviewTransportRollbackRestoresMaster`.

### R-06 — High: Общий lock охватывает не всех писателей config.json
Связь: **A-12**. Места: `internal/api/ipv4dns.go:36-74; internal/api/masking.go:154-192; internal/balancer/strip_legacy.go:15-58; internal/api/master_config.go:71-96; internal/balancer/controller.go:1089-1091`.

**Доказательство:** При уже удерживаемом balancer.LockMasterConfig реальный ensureMasterIPv4DNS всё равно переписывает тот же файл. По исходникам masking и StripLegacyCountryRules также обходят lock; StripLegacy использует прямой WriteFile.
**Причина:** Сериализованы только rewriteMasterOutbound и applyRoutingRules. Параллельный RestoreInbounds/маскировка может потерять изменения. Тест 60 RMW сам вручную берёт lock и не вызывает реальные writer-методы.
**Исправление/acceptance:** Один общий RMW-API во внутреннем пакете, использовать во ВСЕХ writers; тест реальных production путей, а не только mutex primitives.
**Reviewer tests:** `TestReviewMasterDNSWriterHonorsConfigLock`.

### R-07 — High: Бот больше не создаёт клиентов на каскадном мастере
Связь: **A-03**. Места: `internal/bot/handlers.go:243-260; internal/api/client_provision.go:28-33`.

**Доказательство:** Bot.CreateClient с подключённым настоящим ProvisionClientAccess и одной enabled нодой возвращает «country обязателен» и удаляет созданную строку.
**Причина:** Бот создаёт Client без Country, общий service теперь требует непустую страну при nodeCount>0.
**Исправление/acceptance:** Определить согласованный default country/any либо шаг выбора; единый контракт API/бота, regression с enabled node, не только solo.
**Reviewer tests:** `TestReviewBotCreateWorksWithCascade`.

### R-08 — High: AWG start возвращает пустой pub_key после устранения гонки
Связь: **A-20 regression**. Места: `cmd/agent/tunnel.go:86-100,109-115,140-148; internal/api/awg_cascade.go:192-195,211-230`.

**Доказательство:** Подтверждено трассировкой кода, НЕ live: master не отправляет pub_key, startAWGTunnel(cfg awgTunnelConfig) принимает cfg по значению и изменяет только копию; handler отдаёт исходный cfg.PubKey, то есть пустую строку.
**Причина:** Гонка чтения глобального awgSrv убрана, но возвращаемого локального результата из startAWGTunnel нет.
**Исправление/acceptance:** Возвращать immutable result/pubkey (либо pointer при чётком владении); отдельный тест handler start с generated keys и concurrent stop. Живой AWG/TUN/NAT в этом ревью не запускался.
**Уровень проверки:** прямой code-path review; runtime failure-injection для этого пункта не выполнен.

### R-09 — High: Assign всё ещё удаляет рабочее правило при ошибке AddRule
Связь: **A-15 (Orchestrator)**. Места: `internal/balancer/balancer.go:180-189`.

**Доказательство:** Живой Xray содержит старое правило; обёртка gRPC инъецирует Unavailable только AddRule, RemoveRule остаётся настоящим. Assign возвращает ошибку, старое правило реально удалено, SQLite assignment остаётся.
**Причина:** Любая ошибка add трактуется как duplicate; remove выполняется даже на transport error; неуспешный restore игнорируется. ordered ReplaceRules по-прежнему не используется.
**Исправление/acceptance:** Сохраняющий порядок atomic replacement/repair без destructive remove на произвольной ошибке; гарантированный rollback с проверкой.
**Reviewer tests:** `TestReviewAssignFailurePreservesLiveRule`.

### R-10 — High: Дрейф правил всё ещё маскируется рекламным правилом или неверным outbound
Связь: **A-16 (Orchestrator)**. Места: `internal/balancer/controller.go:557-571; internal/xray/client.go:163-178`.

**Доказательство:** Два живых сценария: вместо expected c: есть только ads:, либо c: указывает на direct вместо assigned node. RulesMissing в обоих случаях false.
**Причина:** Сравниваются только количества; CountUserRules включает ads:/af*/ap*. Неверное соответствие tag/email/outbound не проверяется.
**Исправление/acceptance:** Сравнивать ожидаемый и живой набор по идентичности и target; отдельные tests partial loss/ads-only/wrong target.
**Reviewer tests:** `TestReviewRulesMissingVerifiesExpectedRule`.

### R-11 — Medium: Невалидный DNS по-прежнему оставляет частично применённый routing mode
Связь: **A-27**. Места: `internal/api/routing_mode.go:39-46,69-104; internal/store/dns.go:18-25`.

**Доказательство:** POST {mode:ru-direct,dns:{domestic:not-an-address,remote:[1.1.1.1]}} даёт 400, но RoutingMode уже ru-direct вместо исходного solo.
**Причина:** До commit проверен Always и Mode, но ValidateDNS остаётся внутри позднего SetDNSSettings; общей DB-транзакции нет.
**Исправление/acceptance:** Валидировать весь request заранее, применять все settings одной транзакцией; success events и live sync только после commit.
**Reviewer tests:** `TestReviewRoutingInvalidDNSIsAtomic`.

### R-12 — Medium: Public country rollback может сообщить откат, которого не было
Связь: **A-28**. Места: `internal/api/public_country.go:97-104; internal/store/country_change.go:31-39`.

**Доказательство:** Исходная NL больше не имеет enabled node, новая DE enabled/down. Assignment падает; повторная ChangeClientCountry(NL) отклоняет старую страну; ответ country=NL, SQLite country=DE.
**Причина:** Compensation снова проходит forward-валидацию доступности; её ошибка игнорируется.
**Исправление/acceptance:** Восстанавливать сохранённый snapshot без повторной forward-валидации; проверять rollback error и реальное состояние в ответе.
**Reviewer tests:** `TestReviewCountryRollbackRestoresUnavailableOldCountry`.

### R-13 — High: Явные proxy/proxy-IP правила всё ещё теряются в Xray; форматы не эквивалентны
Связь: **A-24 incomplete**. Места: `internal/routing/routing.go:207-222; cmd/panel/main.go:578-600,650-657; internal/subscription/formats.go:311-420`.

**Доказательство:** XrayRules получает direct example.org + explicit proxy full:vip.example.org + proxy IP и полностью выбрасывает оба proxy-условия. Проверено serialised rules. Sing-box по-прежнему не принимает custom/base rules; ветка INCY вне antifilter использует rMode, а не вычисленный mergeMode (allowed=false не учтён).
**Причина:** Исправлена лишь передача base в две ветки; сам генератор игнорирует proxy-аргументы, sing-box оставлен «limitation», а полный matrix не добавлен.
**Исправление/acceptance:** Общая policy model и матрица owner/custom/allowed × formats; согласовать приоритет block/proxy/direct, не закрывать A-24 одним комментарием об ограничении.
**Reviewer tests:** `TestReviewXrayRulesRetainExplicitProxyPolicy`.

### R-14 — Medium: Data race на ленивой инициализации API-key limiter
Связь: **new API keys**. Места: `internal/api/apikeys.go:104-109; internal/api/api.go:51-60`.

**Доказательство:** Параллельный вызов реального пути apiKeyLimiter().allow на новом Server под -race даёт DATA RACE (read/write s.apiKeyFails, publication state).
**Причина:** Незащищённые nil-check и присваивание; внутренний mutex лимитера не защищает указатель Server.
**Исправление/acceptance:** Инициализация в NewServer либо sync.Once; HTTP concurrent-invalid-key regression.
**Reviewer tests:** `TestReviewLazyLimiterConcurrency`.

### R-15 — Medium: Поиск событий производится после пагинации и считает неверный total
Связь: **new B+C**. Места: `internal/api/logs.go:140-149,172-186`.

**Доказательство:** Одно needle-событие и пять более новых unrelated, запрос kind=review&q=needle&limit=2: total=6, events=[] вместо total=1 и найденного события.
**Причина:** q фильтрует уже SQL LIMIT/OFFSET страницу, не весь набор; COUNT не учитывает q.
**Исправление/acceptance:** WHERE для q и общий predicate для count/list, затем pagination; escaped literal search, тест match за пределами первой страницы.
**Reviewer tests:** `TestReviewEventsSearchBeforePagination`.

### R-16 — Medium: Переполнение offset вызывает panic обработчика логов
Связь: **new B+C**. Места: `internal/api/logs.go:76-84,193-209`.

**Доказательство:** GET /api/logs?offset=9223372036854775807&limit=100: целое парсится, offset+limit переполняется; slice panic с отрицательной верхней границей. Router Recoverer превращает в 500, а НЕ доказанное падение всей панели.
**Причина:** end вычислен до clamp offset и без overflow-check.
**Исправление/acceptance:** Сначала clamp offset, потом безопасно вычислить page length; валидация максимальных значений.
**Reviewer tests:** `TestReviewLogsExtremeOffsetDoesNotPanic`.

### R-17 — Medium: На старте Hysteria2 снова получает ложное MTU ok и ненужное reapply
Связь: **A-01 startup path**. Места: `internal/api/mtu_sync.go:29-53; internal/api/mtu.go:279-282`.

**Доказательство:** SyncNodeMTUs для hysteria2 с явным MTU на stub окружении публикует mtu/ok «досинхронизирован на обоих концах», хотя MTUSupported=false и поле не применяется.
**Причина:** Основной setNodeMTU исправлен на warn, но startup sync не проверяет unsupported transport; masterOutboundMTU для hy2 всегда 0 → повторный apply при каждом старте.
**Исправление/acceptance:** Единый capability-aware apply result для HTTP/startup/default paths; skip unsupported с честным статусом.
**Reviewer tests:** `TestReviewHysteriaStartupMTUDoesNotClaimSuccess`.

### R-18 — Medium: MTU probe по-прежнему рекомендует результат при нуле успешных ping
Связь: **A-34 untouched**. Места: `internal/api/mtu.go:210-225`.

**Доказательство:** Все ping в stub возвращают exit1; API всё равно ok=true, path_mtu=1000.
**Причина:** best инициализирован минимальным MTU без отдельного индикатора успеха.
**Исправление/acceptance:** Отдельный success flag, ошибка измерения/сети вместо выдуманного результата.
**Reviewer tests:** `TestReviewMTUProbeFailsWhenAllPingsFail`.

### R-19 — High: Пять провалов gRPC reconnect всё ещё завершаются nil из restartXrayAndSync
Связь: **A-10 incomplete**. Места: `internal/api/xray_restart.go:42-54`.

**Доказательство:** Подтверждено code-path review, НЕ failure-injection: после исчерпания всех пяти Reconnect ошибок выполнение безусловно доходит до go RestoreInbounds() и return nil; restore запущен асинхронно и не подтверждён.
**Причина:** Проверены systemctl restart и active, но actual gRPC readiness/sync по-прежнему не входит в успешный контракт.
**Исправление/acceptance:** Возвращать последнюю reconnect/restore ошибку; readiness и success должны подтверждать новый runtime, а не только active процесс.
**Уровень проверки:** прямой code-path review; runtime failure-injection для этого пункта не выполнен.

## Почему прежние тесты не поймали дефекты

- API keys: helpers обходят реальный secret-prefix mux, поэтому guard на неправильном URL выглядит исправным.
- Provision/revoke: новые live regression tests покрывают VLESS, но не Hysteria rebuild до удаления/disable; bot create проверяется преимущественно в solo-среде.
- A-12: тест 60 concurrent RMW вручную берёт masterConfigMu в каждой goroutine. Он доказывает исправность mutex, но не охват всех настоящих writers.
- A-31: `TestReapplyInheritingNodesNoPanic` проверяет отсутствие паники на пустом store/AWG no-op, а не применение значения к двум концам либо ошибки по нодам.
- A-30: тест вызывает RegisterDevice напрямую, не публичный handler. Код handler действительно изменён на fail-closed, но это более слабое доказательство, чем full-route тест.
- A-25: busy regression использует ту же SQLite pool с MaxOpenConns=1 и не доказывает достижение `busy!=0`: Create может просто ждать освобождения connection. Финализация архива A-02 выглядит исправленной; согласованный snapshot DB при конкурентной записи отдельно не доказан.
- MTU schema tests правильно читают pinned SocketConfig/TCPMaxSeg и предотвращают старое игнорируемое поле, но сами по себе не доказывают MSS на реальном socket/в сети.

## Остатки прежнего аудита и ограничения

- **A-33 не закрыт:** `internal/api/webhook.go:36-43` по-прежнему отвечает `sent:true` после queue-only `Webhook.Test` (`internal/notify/webhook.go:130-134`). В этом ревью webhook во внешнюю сеть не отправлялся.
- **A-35 не закрыт:** `cmd/panel/main.go` по-прежнему передаёт `RoutingAllowed:false`; editor скрыт независимо от allowed.
- **A-26 — upstream race:** в этом полном прогоне не воспроизвёлся, но это не основание объявлять исторически доказанную гонку исправленной.
- **A-32:** O_EXCL предотвращает перезапись архива, но имя всё ещё миллисекундное; конкурентные Create могут завершаться конфликтом имён. Full concurrent backup/retention drill не выполнен.
- **A-09:** random ID существенно снижает вероятность коллизии; отдельные NodeExists + Upsert всё ещё не являются atomic insert-only. Эксплуатация криптослучайной коллизии здесь не утверждается.
- **A-14:** precheck добавлен, но затем AllAssignments/AllNodes/AllClients местами повторно читаются с игнорированием ошибок; единый согласованный вход builder не доказан.
- Для log retention `log_max_mb/log_keep_days` чтение из settings есть, но пользовательского пути записи этих настроек в snapshot не найдено (setSettings whitelist их не принимает).
- Отдельно требуют live/стендовых проверок: AWG start/stop и generated pubkey, agent restart/rollback, grpc reconnect после аварии, сетевое применение MSS, реальная подписка на каждом клиенте, backup restore, auto-rollback обновления.
- До устранения R-01…R-19 не считать 1.3 принятым и не переходить к широкому split. Split ранее отложен владельцем; этим аудитом он не разрешается.

## Доказательства и команды

Все файлы ниже находятся в `reports/2026-12-04-followup-review/`:
- `findings.json` — машинный список находок; `baseline-gates.json` — реальные exit codes.
- `baseline-test.log`, `baseline-race.log` — полные JSON-логи исходной suite.
- `review-api.log`, `review-balancer.log`, `review-routing.log`, `review-limiter-race.log` — reviewer repro.
- `repro/internal/.../*.go.txt` — новые тесты для изолированной копии; они намеренно RED до исправления дефектов.

```bash
cd /home/hermes/.hermes/cache/scratch/xkit-review-repro-20261204T133432Z
go test ./internal/api ./internal/balancer ./internal/routing -run "^TestReview" -count=1 -v
go test -race ./internal/api -run "^TestReviewLazyLimiterConcurrency$" -count=1 -v
```

## Второе независимое ревью

QA завершён (`deleg_ad57e4c5`); сырые замечания сохранены в `security-review-20261204.md`. Его сводка не является подтверждением всех 25 пунктов: в ней есть противоречивые и требующие отдельного воспроизведения утверждения. Они НЕ прибавлены автоматически к 19 находкам этого отчёта.

## Кросс-проверка завершённого авто-отката

После этого snapshot Developer завершил авто-откат (`deleg_c5cbc30b`). Orchestrator проверил новый код отдельно: **7 проблем, воспроизведённых 8 reviewer-тестами**; авто-откат не принят. Build/vet/staticcheck проходят, 11 выбранных авторских тестов проходят, reviewer safety tests под `-race` завершаются exit 1 по логическим assertions. Подробности, ограничения и доказательства: `2026-12-04-rollback-cross-review.md`; артефакты: `2026-12-04-followup-review/rollback-review/`. Старый полный PASS не выдаётся за проверку нового дерева. Код приложения при ревью не менялся.
