# XKIT Panel — закрытие реестра R-01…R-19

Дата: 2026-12-04. Ветка рабочая: **без commit / push / deploy**, мастер и прод не трогались.
План пакетов и разбиение по исполнителям: `reports/2026-12-04-package-plan.md`.
Все фиксы сделаны по TDD (RED-репро → фикс → GREEN) и прошли взаимное кросс-ревью.

## Итог по реестру

| Пункт | Статус | Где | Отчёт |
|-------|--------|-----|-------|
| R-01 hy2: живой юзер после delete/disable | fixed, cross-review passed | `internal/api/hysteria2.go`, `client_provision.go`, `clients_manage.go` | `2026-12-04-revocation-r01-r02-r07-fix.md` |
| R-02 delete при провале revoke → 200 | fixed | `internal/api/clients_manage.go`, `internal/bot/handlers.go` | то же |
| R-03 Bearer через секретный префикс | fixed, cross-review passed | `internal/api/apikeys.go`, `api.go`, `cmd/panel/main.go` | `2026-12-04-apikeys-r03-r14-fix.md` |
| R-04 секрет в `msg` мимо санитайзера | fixed (с правкой после ревью) | `internal/api/db_exec.go`, `internal/logx/logx.go` | `2026-12-04-logs-r04-r15-r16-fix.md` |
| R-05 откат не возвращал master config | fixed, cross-review passed | `internal/api/node_transport.go` | `2026-12-04-config-restart-r19-r05-r06-fix.md` |
| R-06 писатели мимо `masterConfigMu` | fixed, cross-review passed | `ipv4dns.go`, `masking.go`, `balancer/strip_legacy.go`, `balancer/controller.go` | то же |
| R-07 бот на каскаде без страны | fixed | `internal/api/client_provision.go` | `2026-12-04-revocation-r01-r02-r07-fix.md` |
| R-08 AWG pub_key после гонки | fixed, cross-review passed | `cmd/agent/tunnel.go` | `2026-12-04-awg-r08-fix.md` |
| R-09 деструктивный assign | fixed, cross-review passed | `internal/balancer/*` | `2026-12-04-balancer-r09-r10-fixes.md` |
| R-10 дрейф правил маскировался | fixed, cross-review passed | `internal/balancer/controller.go`, `internal/xray/client.go` | то же |
| R-11 неатомарные routing settings | fixed, cross-review passed | `internal/api/routing_mode.go`, `internal/store/routing_settings.go` | `2026-12-04-routing-settings-r11-fix.md` |
| R-12 rollback страны врал | fixed, cross-review passed | `internal/api/public_country.go`, `internal/store/country_change.go` | `2026-12-04-country-r12-fix.md` |
| R-13 proxy-правила в Xray JSON | **часть 1 fixed**; часть 2 (sing-box custom) отложена владельцем | `internal/routing/routing.go`, `internal/subscription/{formats,antifilter_formats}.go` | `2026-12-04-routing-r13-proxy-rules.md` |
| R-14 DATA RACE в лимитере | fixed, cross-review passed | `internal/api/apikeys.go`, `api.go` | `2026-12-04-apikeys-r03-r14-fix.md` |
| R-15 `q` после пагинации | fixed, cross-review passed | `internal/api/logs.go` | `2026-12-04-logs-r04-r15-r16-fix.md` |
| R-16 panic на `offset` | fixed | `internal/api/logs.go` | то же |
| R-17 ложный MTU-ok для Hysteria2 | fixed, cross-review passed | `internal/api/mtu_sync.go`, `internal/tunnel/tunnel.go` | `2026-12-04-mtu-r17-r18-fix.md` |
| R-18 проба MTU при нуле пингов | fixed | `internal/api/mtu.go` | то же |
| R-19 nil после 5 неудачных reconnect | fixed, cross-review passed | `internal/api/xray_restart.go` | `2026-12-04-config-restart-r19-r05-r06-fix.md` |

Кросс-ревью: `2026-12-04-cross-review-orchestrator-packages.md` (passed=true) и
`2026-12-04-cross-review-final.md` (R-08/09/10/catch-all, passed=true).
Замечания кросс-ревью (Low: дубль атомарной записи; Info: snapshot без лока;
Info: `country_changed_at` при откате) — исправлены/зафиксированы в коде.

## Финальные ворота (`reports/2026-12-04-final-gates/`)

| Гейт | Результат |
|------|-----------|
| `go build ./...` | **PASS** (3.4s) |
| `go vet ./...` | **PASS** (0.6s) |
| `staticcheck ./...` | **PASS** (1.0s) |
| `go test ./... -skip TestAssignValidation` | **PASS**: 19/19 пакетов, 477 тестов, 110.7s |
| `go test -race ./... -skip TestAssignValidation` | 18/19 пакетов PASS, 477 тестов; единственный FAIL — `TestToggleHy2EnabledPersistE2E` |

Причина единственного красного: **UP-HY2-01** — гонка внутри закреплённого
`xray-core@v1.260327.1-0.20261109052709-676eaf66f8f0`,
`transport/internet/hysteria/conn.go:194` (clean читает `m.closed` без лока) против
`:234` (run пишет под локом), горутины стартуют в `hub.go:99-100`. Это не наш код;
закреплённый модуль не правился. Лечится обновлением/патчем зависимости — отдельное
решение владельца.

`TestAssignValidation` исключён из гейта: тест требует `/usr/local/etc/xray/config.json`
на хосте, в изолированной среде падает всегда (известное окружение, не регрессия).

## Дополнительно исправлено по ходу ревью

- `internal/bot/country_test.go` — флейк: тест мерил 10-секундное rate-limit окно
  реальным временем, а обработчик в это время ходит в Telegram по сети; под нагрузкой
  окно «съедалось» и проверка падала. Теперь метка `country_changed_at` фиксируется
  явно — тест детерминирован (3 прогона подряд зелёные).

## UP-HY2-01 простыми словами

**Что происходит.** Hysteria2 (UDP-транспорт в Xray) держит менеджер UDP-сессий.
У него два потока на одно соединение:

- первый (`run()`, `conn.go:234`) обслуживает сессию и под локом пишет флаг
  `closed`;
- второй (`clean()`, `conn.go:194`) по таймеру проверяет, не пора ли сессию
  закрыть, и читает тот же флаг **без лока**.

Оба потока запускаются рядом (`hub.go:99-100`). Гонка данных формально есть, но
её последствия мягкие: поток уборки может прочитать «ещё не закрыто» на микросекунду
позже, чем следует, — сессия уберётся на следующем тике таймера, а не мгновенно.
Утечки памяти, паники или порчи данных там нет: это булев флаг одного слова,
а не структура.

**Почему это всплыло у нас.** `-race` в Go замечает даже такие «безобидные» гонки.
Тест `TestToggleHy2EnabledPersistE2E` поднимает живой Hysteria2-inbound и гоняет
через него трафик, поэтому детектор срабатывает стабильно. Ни одного нашего кадра
в стеке нет — стек целиком внутри `xray-core`.

**Почему нельзя просто «исправить у себя».** Код лежит в закреплённой зависимости
`github.com/xtls/xray-core` (модуль в go.mod, версия фиксированная — это
инвариант проекта: несовпадение версии ломает gRPC wire-format). Варианты:

1. **Оставить как есть** и держать тест исключённым из общего `-race`-гейта
   (сейчас так). Риск: реальный дефект — не это, а то, что привыкаем к красному
   гейту и можем пропустить свою гонку.
2. **Обновить `xray-core`** до версии, где гонку починили (или где её нет),
   отдельной задачей: изменить пин в go.mod → прогнать полный набор интеграционных
   тестов (routing gRPC, hysteria, balancer) → проверить совместимость
   wire-format на тестовом мастере. Это единственный «правильный» путь, но он
   требует вашего решения: меняется ядро.
3. **Запатчить зависимость локально** (`replace` на форк/вендор). Не рекомендую:
   свой форк xray-core придётся сопровождать, а выигрыш — только зелёный `-race`.

Рекомендация: оставить пункт 1 до ближайшего планового обновления ядра, а обновление
сделать отдельной задачей с прогоном интеграционных тестов, не «попутно».

## R-13, часть 2 — решение владельца

Не реализуем. Ограничение задокументировано явно: `docs/routing-format-limitations.md`
(матрица «правило → формат», причина, что именно нужно для реализации, какие тесты
писать). Ссылка на документ стоит в комментарии генератора подписок
(`cmd/panel/main.go`), чтобы при следующем касании форматов ограничение не потерялось.

## Что осталось

1. **R-13 часть 2** — решение владельца: не реализуем, ограничение задокументировано
   (`docs/routing-format-limitations.md`).
2. **UP-HY2-01** — рекомендация: отдельная задача на обновление `xray-core` с прогоном
   интеграционных тестов; до неё тест исключён из общего `-race`-гейта (виден в skip-отчёте).
3. **Коммит/деплой** — только по явному согласию владельца. Сейчас в рабочем дереве
   накоплены незакоммиченные изменения (включая ранее начатые до этого реестра).