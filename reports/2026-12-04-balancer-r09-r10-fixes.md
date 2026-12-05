# R-09/R-10 — исправления Orchestrator (локально, без commit/push)

Статус: реализация, targeted tests и package-wide tests/race пройдены; независимое cross-review ещё не принято. Developer параллельно исправляет только RB-01…RB-07 в API/main/UI.

## Что изменено

- `Balancer.Assign` больше не трактует произвольный AddRule error как duplicate и не вызывает RemoveRule. Использует ordered full `ReplaceRules` с общим набором пользовательских правил, вставленным выше catch-all. Повторный assign идемпотентен.
- `assignment_routing.go` строит proposed routing без записи нового assignment в SQLite. SetAssignment выполняется только после успешного RPC. При ошибке RPC (включая «сервер применил, ответ потерян») или ошибке записи DB выполняется bounded compensation прежнего набора с независимым от отмены caller context. Ошибка compensation возвращается и записывается отдельным routing/error событием — ложного успеха нет.
- `routing_plan.go` — одна точка выбора базового assignment клиента по clients.country/any/пустой стране, enabled/down и режиму; та же модель используется Assign, SyncRules и RulesMissing. Это checked input set отдельных SQL-запросов, НЕ общая SQL-транзакция и НЕ гарантия атомарного межсистемного commit.
- `RulesMissing` сравнивает ожидаемые ruleTag→target, а не количества. Рекламные/чужие правила больше не маскируют отсутствие базового, исторические country assignments не создают ложный дрейф. Для базовых c:-правил дополнительно проверяется TestRoute клиента — ловит неправильный user и правило за catch-all. DB/RPC read error не считается доказательством потери правил.
- `syncAllRulesInner` использует тот же builder вместо дублирования выбора назначений; Controller.mu не удерживается при gRPC.
- Распознавание catch-all расширено на network-only правила с проверкой остальных условий; тест с настоящим TCP Network предотвратил ложный PASS синтетического Network_Unknown.
- `xray.TestRoute` явно проверяет TCP/443, не неизвестную сеть. Static snapshot и balancers сохраняются; live-only survey берётся из существующего registry.
- Идемпотентный legacy test получил локальный config fixture: полный ordered replacement не должен продолжать работу без исходной routing-секции. Assertions не ослаблены.

## Проверки к текущему моменту

- RED исходного R-09 и реального TCP network-only catch-all зафиксирован в `reports/2026-12-04-balancer-fixes/r09-red.log` и `r09-network-red.log`.
- RED R-10: ads-only, неправильные target/user/tag/порядок и ложный дрейф от исторических country assignments — `r10-red.log`.
- Targeted `go test -race ./internal/balancer -run '^(TestR09|TestR10|TestAssignIdempotent|TestRulesMissing)' -count=1 -v` — exit 0, `targeted-race.log`.
- Добавлены failure-injection проверки: потерянный RPC reply после реального apply+отмена caller; DB trigger failure после успешного runtime apply; компенсация тоже падает → видимая ошибка/event; сохранение foreign domain rule, balancer и survey, repeated assign без дублей.
- Первый полный scoped suite до fixture correction дал единственный FAIL TestAssignIdempotent из-за отсутствовавшего config.json; воспроизведено и исправлено добавлением fixture, targeted тест проходит. Не выдаётся за исправление runtime дефекта через ослабление проверки.

## Файлы зоны и запрос к независимому reviewer

Production: `internal/balancer/{balancer.go,controller.go,assignment_routing.go,routing_plan.go}`, `internal/xray/client.go`.
Tests: `internal/balancer/{reaudit_r09_r10_test.go,reaudit_r09_failures_test.go,reaudit_r10_test.go,assign_idempotent_test.go}`.

Проверить READ-ONLY:
1. Нет ли потери порядка/условий static rules, balancers, survey; корректен ли разбор network-only catch-all.
2. Согласованы ли failed RPC/DB commit/compensation, не скрываются ли ошибки; не обещается ли невозможная распределённая атомарность.
3. Общий выбор canonical base: country/any/пустая строка, fallback, disabled/down/solo/antifilter; нет ли новых ложных recovery loops.
4. Lock order rulesMu → masterConfigMu/SQL без Controller.mu на gRPC; конкурентные Assign+Sync+reconnect.
5. TestRoute probe/лимиты: pinned ListRule возвращает только tag/target, НЕ полный user/domain/IP predicate. Для conditional antifilter/ads подтверждается tag/target, а не каждый загруженный predicate. Не объявлять весь live routing семантически доказанным.

## Границы

- Не исправлены и не объявлены закрытыми остальные R-01…R-19 или сырые SEC-01…SEC-25. Полная миграция и разделение internal/api не выполняются.
- Полноценная crash-durable distributed DB/file/runtime transaction не реализована: runtime compensation best-effort, её отказ наблюдаем. После successful Assign Controller пересинхронизирует персистентные правила штатным путём.
- Статический config и зарегистрированный survey — известные источники полного routing; неизвестные внешние live-only правила, не представленные в config/registry, не могут быть реконструированы через ограниченный ListRule API.
- Production, SSH, мастер, systemctl, публикации не тронуты. Source edits только в рабочих пакетах, логи/отчёт в repo.

## Завершённый scoped прогон

`reports/2026-12-04-balancer-fixes/gates.json` сохраняет первичные exit codes без исправления истории:
- build — 0; vet — 0.
- `go test -json ./internal/balancer ./internal/xray -count=1` — 0, 64.68 с; оба пакета PASS, failures=[];
- `go test -race -json ./internal/balancer ./internal/xray -count=1` — 0, 136.03 с; оба пакета PASS, failures=[];
- первичный staticcheck — 1: U1000, неиспользуемый `ensureRoutingModeRules`, оставшийся после извлечения общей модели.

Search подтвердил отсутствие вызывающих старого wrapper. Удалён только этот неиспользуемый дубликат; никакой suppression/фиктивной ссылки для U1000 не добавлено. После cleanup повторно build/vet/staticcheck и targeted R09/R10/idempotent/RulesMissing — exit 0. Доказательства: `post-cleanup-gates.json` и соответствующие `*-cleanup.log`. Полный tests/race выше выполнялся до удаления неиспользуемого wrapper; следующий combined tree прогон будет после проверки завершённого auto-rollback. Независимый QA получен: одно подтверждённое замечание о catch-all/survey исправлено отдельным пакетом (`2026-12-04-survey-catchall-fix.md`), остальные пункты разобраны там по исходникам и контрактам. Новый targeted -race по xray/balancer/api с общим helper — PASS. Повторное независимое cross-review Developer запрошено (`deleg_fae756f8`); релиз готовым не объявлен.
