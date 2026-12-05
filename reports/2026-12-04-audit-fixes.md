# XKIT Panel — отчёт по исправлениям аудита

**База аудита:** `ca4a5ff` (`refactor/api-split`).
**Проверенный кодовый HEAD:** `1f51e57` (отчёт подготовлен после этого коммита).
**Охват:** только локальный репозиторий; master/SSH, production, push и внешние записи не затрагивались.

## Что исправлено

1. **Создание клиента не перезаписывает существующие учётные данные.** `internal/store/store.go:203-220` — атомарный `InsertClientIfAbsent` (`ON CONFLICT DO NOTHING`); API `internal/clientsapi/create.go:108` и Telegram-бот `internal/bot/handlers.go:249` используют одну операцию. Компенсация provisioning удаляет только строку с совпавшими credentials. Проверки: `internal/store/client_create_test.go:10` (12 конкурентных попыток, ровно один победитель); API проверяет, что дубликат не меняет UUID/subID. Коммит `8d23ddf` (ранний API precheck — `039febf`).
2. **Удаление ноды безопасно при переназначении.** `internal/nodesapi/deletion.go:31-124` — нода исключается из выбора до переназначения; при затронутых назначениях проверяется Xray (`:57`), очистка выполняется транзакционно, ошибки ведут к rollback. `internal/balancer/balancer.go:27,158` — явный `ErrNoAliveNode`; nil-safe синхронизация — `internal/balancer/controller.go`. Проверки: `internal/nodesapi/deletion_test.go:18,149,184`. Коммиты `63ab434`, `e2e3693`.
3. **Изменение протоколов и squad не скрывает сбой синхронизации.** `internal/clientsapi/protocols.go:50-99`, `internal/clientsapi/access.go`, `internal/api/client_protocols.go:25-26`, `internal/api/squads.go:106-109,181-184`: ошибки БД/Xray передаются вызывающему коду; протоколы/squad откатываются при неудаче. Проверки: `internal/api/squads_audit_test.go:12`, тесты протоколов в `internal/clientsapi/access_test.go`. Коммиты `10465b7`, `3836e1c`, `2e0a257`.
4. **Camo-архив не распаковывается поверх активного сайта частями.** `internal/securityapi/camo.go:55,140,180,247`: ZIP распаковывается в staging-каталог на той же ФС, проверяются пути и ошибки чтения/записи; замена сохраняет старый каталог для rollback при ошибке post-swap проверки. Изменение nginx-конфига проходит `nginx -t`, reload выполняется только после успешной проверки, при сбое конфиг восстанавливается. Проверки: `internal/securityapi/camo_audit_test.go:12,39,65,88,113,139`. Коммиты `c782946`, `3dcad46`.
   - **Оговорка:** замена каталога реализована последовательностью rename с rollback, а не Linux `RENAME_EXCHANGE`; остаётся краткое окно между rename. Потеря старого каталога при ошибке закрыта, строгая атомарность обмена не заявляется.
5. **Маскирование doctor-отчётов.** `internal/doctorapi/doctor.go:481-494,523-524`: маскируются IPv6, домены с произвольными TLD и hostname внутри `Check.ID`. Проверки: `internal/doctorapi/doctor_audit_test.go:6,34` подтверждают `2001:db8::1`, `.dev` и ID с hostname. Коммиты `c782946`, `e4929fc`.
6. **Удалены дубли и мёртвый код.** Убрана вторая реализация `syncInboundUsers`, неиспользуемое поле/wiring `SyncInboundUsers` и 7 функций, помеченных `staticcheck U1000`. Каноническая логика sync находится в `internal/clientsapi/access.go`; поле/wiring удалено в `internal/clientsapi/clientsapi.go` и `internal/api/clients_api.go`. Коммиты `ce4e902`, `2e0a257`.
7. **Исправления из независимой перепроверки.** Добавлены атомарная вставка клиента, пропагация ошибок sync в squad callers и проверки Xray до мутаций DeleteNode; тестовые пути обновлены так, чтобы проверять отказ и rollback, а не только happy path.

## Что сознательно не менялось

- **Дубли генераторов UUID/случайных hex между API/ботом/util (`internal/api/manage.go`, `internal/bot/handlers.go`, `internal/util/format.go`)** — отмечено в исходном структурном аудите, но не входило в подтверждённые дефекты текущего набора. В боте остаётся различие поведения при ошибке `crypto/rand`; безопасную консолидацию и тестируемую инъекцию ошибки следует выполнить отдельным шагом.
- **Повторное объявление `masterConfigPath` в `internal/api` и `internal/balancer`** — текущие значения одинаковы (`/usr/local/etc/xray/config.json`), расхождение при runtime override не воспроизведено. Оставлено как структурный риск, а не заявлено исправленным.
- Массовая правка форматирования не выполнялась: `gofmt -l internal cmd` на проверенном дереве показывает 119 файлов, включая 9 файлов выделенных доменных пакетов; это существующий долг за пределами функциональных фиксов.

## Проверки

На кодовом HEAD `1f51e57`:

- `go build ./...` — PASS.
- `go vet ./...` — PASS.
- `go test ./... -count=1 -skip 'TestAssignValidation'` — PASS.
- `go test -race ./... -count=1 -skip 'TestAssignValidation|TestToggleHy2EnabledPersistE2E'` — PASS.
- `staticcheck ./...` — PASS (exit 0).
- Отдельно: `go test -race ./internal/securityapi` — PASS; целевые тесты `clientsapi`, `api`, `store`, `doctorapi` — PASS.

Первый полный race-прогон выявил флаки в `TestMetricsHistoryAggregates`: самый старый fixture был ровно на 300-секундной границе, и задержка до обработки запроса могла исключить его из окна `period=5m`. Тестовые timestamps перенесены внутрь окна (`internal/systemapi/metrics_test.go:70-76`), без изменения production-логики; целевой тест прошёл 20 раз под race. После этого все пять полных gates выше повторно прошли. Тестовый фикс — `1f51e57`.

**Известные ограничения тестовой среды:** `TestAssignValidation` требует `/usr/local/etc/xray/config.json`; `TestToggleHy2EnabledPersistE2E` пропускается в race-прогоне из-за известной upstream timing-гонки Xray. Пропуски не трактовались как подтверждение исправности этих внешних условий. Production nginx/Xray и удалённый сервер не проверялись.

## Независимая перепроверка

Developer провёл read-only cross-review `ca4a5ff..e4929fc`: вердикт **VERIFIED OK, блокирующих замечаний нет**. Независимо подтверждены atomic create API/бота, rollback DeleteNode, propagation ошибок протоколов/squad, Camo staging/nginx rollback, doctor sanitizer и удаление дублей. Developer повторно прошёл build, vet и целевые audit-тесты. `staticcheck` в среде ревьюера отсутствовал; отдельный запуск Orchestrator `/home/hermes/go/bin/staticcheck ./...` на этом дереве завершился с exit 0. После ревью изменён только временной интервал test fixture, затем повторены все полные gates.

Зафиксированы, но не менялись как неблокирующие:
- `internal/clientsapi/access.go:78,155`: часть путей вызывает `XrayAvailable()` без nil-check; production wiring задаёт callback, тесты также. `SyncClientInboundAccess` уже проверяет nil. Оставлено как consistency-only замечание.
- `internal/clientsapi/protocols.go:72-80`: при отказе Xray HTTP-ответ может писать «rollback incomplete», хотя откат БД прошёл, а не прошёл только повторный Xray sync. Статус и сохранённое состояние корректны; текст сообщения косметический.
- `internal/api/squads.go:188`: ошибки назначения в bulk-пути пропускаются без включения в счётчик sync-ошибок; поведение унаследовано, отсутствующие клиенты тоже пропускаются. Отмечено как reporting gap, не как регрессия.

## История

`039febf` → `63ab434` → `10465b7` → `c782946` → `ce4e902` → `3836e1c` → `8d23ddf` → `e2e3693` → `2e0a257` → `3dcad46` → `e4929fc` → `1f51e57`.
