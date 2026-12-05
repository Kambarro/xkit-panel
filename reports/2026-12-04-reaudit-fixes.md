# XKIT Panel — исправления по независимому реаудиту (2026-12-04)

> **АКТУАЛЬНЫЙ ВЕРДИКТ: НЕ ГОТОВО К РЕЛИЗУ.** Повторное ревью Orchestrator-ом обнаружило 19 подтверждённых проблем, включая неполные фиксы и новые регрессии. См. `reports/2026-12-04-followup-review.md` и каталог доказательств `reports/2026-12-04-followup-review/`. Заявления «всё закрыто» ниже являются историческим журналом, а не текущим acceptance. Переоткрыты как минимум A-01 (startup), A-03/A-04, A-10/A-11/A-12, A-15/A-16/A-17, A-20, A-24/A-27/A-28/A-34; A-33/A-35 остаются незакрытыми. API keys и B+C также требуют исправлений. Рабочий код этим ревью не менялся, deploy/commit/push не выполнялись.

Источник: `reports/2026-12-04-independent-reaudit.md` — 36 находок (Critical 8, High 18, Medium 8, Low 2).
Правило: пункт считается закрытым только после подтверждения в коде + регресс-теста (или явного объяснения, почему не воспроизводится).

## 1. Распределение работ

| Зона | Кто | Пункты |
|---|---|---|
| `api`, `bot`, `subscription`, `antifilter`, `routing`, `cmd/panel/web` | Developer | A-01…A-08, A-22, A-25 |
| `store`, `xray`, `balancer`, `tgproxy`, `nodecomm`, `util`, `cmd/agent` | Orchestrator | A-09…A-21, A-23, A-24, A-26 |

## 2. Закрыто (Orchestrator)

| Пункт | Что было | Что сделано | Доказательство |
|---|---|---|---|
| **A-14** | Precheck fail-closed покрывал ноды и клиентов, но не `AllAssignments` — ошибка чтения назначений приводила к стиранию per-user правил | В `syncAllRulesInner` добавлена проверка `AllAssignments`; при ошибке — событие `routing/error` и остановка до любых мутаций | `go build` 0, тесты `balancer` 54с `ok` |
| **A-15** | Идемпотентный `Assign`: `RemoveUserRule` → `AddUserRule`; при сбое добавления клиент оставался без правила | Добавление пробуется первым; при конфликте тега — снятие и повторное добавление; при повторном сбое восстанавливается прежний outbound из ассайна | `TestAssignIdempotent` — `ok` |
| **A-16** | `RulesMissing` видел только полный ноль правил, частичная потеря не лечилась | Дрейф = `live < expected` (с учётом включённых клиентов/нод и solo-режима) | `TestRulesMissing` (3 сценария на живом in-process Xray) — `ok` |
| **A-18** | Без agent-токена `GET /tunnel` отдавал AWG private/preshared ключи | Без токена разрешены только `/metrics`, `/info`, `/health`; `/tunnel` и `/xray` требуют токен даже на GET | `go build ./cmd/agent` 0 |
| **A-19** | Параллельные apply на ноде использовали общие temp/backup файлы | `applyXrayConfig` сериализован через `applyMu` | `go build ./cmd/agent` 0 |
| **A-21** | `mtg-multi Apply` возвращал успех, даже если процесс уже упал | После старта ждём 1.5с: если процесс завершился — ошибка «проверьте конфиг/порт» | `go test ./internal/tgproxy` — `ok` |

## 3. Закрыто в рамках 1.3.0 (параллельно с реаудитом)

**Scoped read-only API-ключи** (Developer, `deleg_86171000`) — задача 1.3.0, не из реаудита:
- таблица `api_keys` (миграция `043_api_keys.sql`): `id, name, key_prefix, key_hash=sha256, scope, created_at, last_used_at, revoked_at, created_by`;
- формат ключа `xk_<id>_<secret>`; секрет показывается один раз, в БД только хеш и префикс;
- middleware: `read` — только GET/HEAD, мутации → 403; `full` — как админ; Bearer на `/api/apikeys` запрещён;
- управление только из админ-сессии: `GET/POST/DELETE /api/apikeys`; события без секрета; rate-limit на неудачи;
- UI: карточка в экспертном режиме, секрет показывается один раз;
- 14 тестов (read/full/revoked/race/no-leak) с `-race`.

**Проверено независимо:** `go build ./...` 0, `go test ./internal/api` 62.7с и `./internal/store` 7с — `ok`, `staticcheck ./internal/api ./internal/store` — 0.

## 4. В работе

- **Developer:** A-01 (честная семантика MTU через `infra/conf.Build`), A-02/A-22/A-25 (финализация архива, безопасный purge, busy WAL), A-03/A-04 (бот create/delete → runtime-доступ), A-05/A-06 (Happ/INCY blocked-list, VMess/SS), A-07/A-08 (fail-open маршрутизации, старт TG-proxy).
- **Orchestrator:** A-09 (предсказуемый `nodeID`), A-26 (race в upstream Xray — оценить обход и зафиксировать как внешний), затем Medium/Low из списка.

## 5. Что НЕ считается закрытым по умолчанию

- Любой пункт, где исправление подтверждено только чтением JSON/файла, но не поведением ядра (см. A-01 — именно так «закрылся» MTU в первом заходе).
- Любой пункт без регресс-теста, если тест возможен.
- Пункты, закрытые «осознанно не меняем» (например, Q-5 из первого аудита), должны иметь это явно в отчёте.

## 6. Внешние проблемы (не правятся в нашем коде)

**A-26 — data race в upstream Xray (Hysteria UDP session).** Зависимость `xray-core/transport/internet/hysteria/conn.go`: `clean()` читает `m.closed` вне блокировки, `run()` пишет под lock. Проявляется как timing-dependent flake в `TestToggleHy2EnabledPersistE2E` (`go test -race ./...`). В нашем коде ничего не исправляется; корректное действие:
- зафиксировать upstream issue/patch (чтение `closed` под `RLock` или `atomic`);
- **не подавлять** race как «тестовую проблему»;
- при обновлении Xray прогонять reconnect/Hysteria suite под `-race`.

Статус: зафиксировано, ждёт апстрима. На релиз не блокирует, но при обновлении ядра проверять первым делом.

## 7. Очередь Developer'а (api-зона, после Critical)

A-09 (предсказуемый `nodeID` в `provision.go:156` — `node-<страна>-<unixtime%10000>` может совпасть и перезаписать ноду), A-10, A-11, A-12, A-13, A-17, A-20, A-23, A-24, A-27…A-31.

## 8. Criticals закрыты (Developer, проверено)

| Пункт | Что сделано |
|---|---|
| **A-01** | MTU применяется через `tcpMaxSeg = MTU − 40` для TCP-транспортов, проверка — декодом через реальные conf-структуры pinned Xray (не чтение JSON). Hysteria2 (UDP) честно помечен как неподдерживаемый, ложный `mtu ok` убран |
| **A-02** | `tar/gzip/file` закрываются **до** success/retention/отправки в TG; O_EXCL; при ошибке архив удаляется |
| **A-25** | `walCheckpoint` читает результат: busy≠0 → retry с backoff |
| **A-03/A-04** | общий сервис `ProvisionClientAccess/RevokeClientAccess` вызывается и из API, и из бота: live-доступ (inbound user, AWG peer, assignment) реально выдаётся/отзывается — проверено через HandlerService живого ядра |
| **A-05** | blocked-домены antifilter сливаются в `ProxySites` для Happ/INCY deeplink |
| **A-06** | SS: host парсится после отделения userinfo; добавлены ветки VMess/SS в Clash и sing-box |
| **A-07** | destructive fallback (`RemoveUserRule`+`AppendRules`) убран: при ошибке снапшота live-набор сохраняется, пишется error-событие |
| **A-08** | tgproxy не стартует без SOCKS (`ErrNoSocksCascade`), Enable-API отдаёт degraded, `OnSwitch` поднимает после готовности |

**A-22 (мой):** `uninstall.sh --purge` больше не удаляет данные, если страховочный архив не создан или пуст — выход с ошибкой и инструкцией.

**Проверки после всего:** `go build ./...` 0, `go vet ./...` 0, `staticcheck ./...` 0, `go test ./...` — без FAIL (новые регресс-тесты под `-race`).

## 9. Остаток реаудита закрыт (Developer, проверено)

Все 11 пунктов api-зоны подтверждены в коде и исправлены; подробности — `reports/2026-12-04-reaudit-zone-fixes.md`.

| Пункт | Суть фикса |
|---|---|
| A-09 | `store.NodeExists` + `generateUniqueNodeID` (криптослучайный суффикс + проверка коллизии, ошибка вместо перезаписи ноды) |
| A-10 | `restartXrayAndSync` возвращает ошибку; агент при сбое `systemctl restart` делает rollback и отдаёт честную ошибку |
| A-11 | `applyTransport` снимает снимок состояния и делает `rollbackTransport` при провале мастер-стороны (нода/БД/AWG) |
| A-12 | **единый `masterConfigMu`** на всех RMW `config.json` (api + balancer); рестарт вне мьютекса; тест 60 конкурентных RMW без lost update под `-race` |
| A-13 | реестр survey-правил + `MergeSurveyRules`: sync и survey не удаляют правила активного замера |
| A-17 | disable клиента/инбаунда: ошибка реального revoke → 500, `enabled=0` не коммитится |
| A-20 | pubkey туннеля фиксируется под блокировкой, handler не читает `awgSrv` после unlock |
| A-23 | провижининг не завершается `done`, если master outbound не установлен |
| A-24 | merged rules собираются один раз и кормят Clash/Xray как Happ; sing-box — документированное ограничение |
| A-27 | `POST /api/routing/mode` валидирует все поля до commit, один `SyncRulesNow` в конце |
| A-28 | ошибка assignment → откат страны, `ok:false/degraded` |
| A-29 | `routing.NormalizeTokenList` на границе API + защита в Clash-генераторе (нет `DOMAIN-SUFFIX,,DIRECT`) |
| A-30 | HWID: ошибка `RegisterDevice` → 400 (fail-closed) |
| A-31 | `reapplyInheritingNodes`: смена default MTU переприменяется к нодам-наследникам |

**Проверки (мой независимый прогон после его правок):** `go build ./...` 0, `go vet ./...` 0, `staticcheck ./...` 0, `go test ./...` — без FAIL.

**Остаётся:** авто-откат самообновления (в работе) — последний пункт 1.3.0, затем сплит `internal/api` (1.4).
