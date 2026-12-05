# Пакеты исправлений после инвентаризации R-01…R-19

Дата: 2026-12-04. Ветка рабочая, коммитов/push/деплоя нет.

Основание: `reports/2026-12-04-remaining-audit-inventory.md` (19 находок: 4 fixed, 13 open).

## Распараллеливание (без пересечения файлов)

| Волна | Исполнитель | Пакет | Файлы | Статус |
|-------|-------------|-------|-------|--------|
| 1 | Orchestrator | **Отзыв доступа + бот**: R-01, R-02, R-07 | `internal/api/client_provision.go`, `internal/api/clients_manage.go`, `internal/api/hysteria2.go` | **кросс-ревью принято** (`reports/2026-12-04-cross-review-orchestrator-packages.md`, passed=true) |
| 1 | Developer | **API-ключи**: R-03 (Bearer управляет ключами через префикс), R-14 (DATA RACE в ленивой инициализации лимитера) | `internal/api/apikeys.go`, `internal/api/api.go`, `cmd/panel/main.go` | **принято кросс-ревью Orchestrator**: канонический путь со снятием префикса (`SetAPIPrefix`), `sync.Once` на лимитер; независимо прогнаны `TestR03*`/`TestR14*` `-race -count=2` и существующие API-key/auth тесты — PASS |
| 2 | Orchestrator | **Конфиг/рестарт**: R-19, R-05, R-06 | `internal/api/xray_restart.go`, `internal/api/node_transport.go`, `internal/api/ipv4dns.go`, `internal/api/masking.go`, `internal/api/master_config.go`, `internal/balancer/strip_legacy.go`, `internal/balancer/controller.go` | **кросс-ревью принято**; замечания Low+2 info исправлены: единый `balancer.WriteConfigAtomic`, snapshot под локом, комментарий про `country_changed_at` |
| 2 | Developer | **Логи/секреты + пагинация**: R-04 (токен в msg мимо санитайзера), R-15 (q после LIMIT, total без q), R-16 (panic на offset) | `internal/api/db_exec.go`, `internal/logx/logx.go`, `internal/api/logs.go` | **принято с правкой**: R-15/R-16 без замечаний; в R-04 кросс-ревью нашло, что `sanitizeMsg` не маскирует bare `token=`/`password=`/`api_key=` — исправлено Orchestrator (`isSensitiveKey` + итеративное вырезание значения, тесты в `internal/logx/sanitize_msg_test.go`), `-race` PASS. Отчёт: `reports/2026-12-04-logs-r04-r15-r16-fix.md` §6 |
| 3 | Developer | **Пагинация**: R-15, R-16 — выполнено в пакете `deleg_840f4d14`, принято кросс-ревью | `internal/api/logs.go` | done |
| 3 | Orchestrator | **Country rollback**: R-12 (откат не восстанавливает снапшот страны) | `internal/api/public_country.go`, `internal/store/country_change.go` | **кросс-ревью принято** (passed=true, informational про `country_changed_at` зафиксирован комментарием); `reports/2026-12-04-country-r12-fix.md` |
| 4 | Orchestrator (Developer был занят) | **MTU**: R-17 (ложный ok для hy2), R-18 (проба возвращает min при нуле успехов) | `internal/api/mtu.go`, `internal/api/mtu_sync.go`, `internal/tunnel/tunnel.go` | **кросс-ревью принято** (passed=true); `reports/2026-12-04-mtu-r17-r18-fix.md` |
| 4 | Orchestrator | **Routing-полнота**: R-13 часть 1 (proxy/proxy-IP правила в Xray JSON, приоритет над RU-direct, antifilter → proxy-first). Часть 2 (sing-box custom) отложена решением владельца | `internal/routing/routing.go`, `internal/subscription/{formats,antifilter_formats}.go` | **кросс-ревью принято** (passed=true, маркер не утекает, порядок верный); `reports/2026-12-04-routing-r13-proxy-rules.md` |

Правила волн: одна логика = одна точка; каждый пакет — RED-тест из репро → фикс → GREEN; после волны обязательное кросс-ревью в обе стороны; общий `go test ./...` повторяется после закрытия волны.

## Волна 1 — Orchestrator: R-01/R-02/R-07

Репро-тесты (источник правды): `reports/2026-12-04-followup-review/repro/internal/api/orchestrator_review_test.go.txt`
— `TestReviewHysteriaDeleteActuallyRevokes`, `TestReviewHysteriaDisableActuallyRevokes`, `TestReviewDeleteAbortOnRevokeFailure`, `TestReviewBotCreateWorksWithCascade`.

Причины (подтверждены чтением кода):
- **R-01**: `syncHysteria2Access` собирает effective set из `EnabledClients()`, а на момент revoke/disable строка клиента ещё `enabled=1` → пересоздание inbound возвращает юзера в `clients[]`.
- **R-02**: `deleteClient` (и бот `doDelete`) логируют warn при ошибке revoke и продолжают DELETE + 200.
- **R-07**: `ProvisionClientAccess` требует `country` при `nodeCount>0`, а бот создаёт клиента без страны.

План фикса:
1. `syncHysteria2AccessExcluding(ctx, ib, exclude map[string]bool)`; `syncHysteria2Access` — тонкая обёртка с `nil`. Revoke и toggle-disable передают `{email: true}`.
2. `deleteClient`: ошибка revoke → 500 + событие `error`, строку не удаляем. Бот `doDelete`: ошибка → сообщение об ошибке, DELETE не выполняется.
3. `ProvisionClientAccess`: при `nodeCount>0 && cl.Country==""` выбрать дефолтную страну из включённых нод (alive приоритетнее), сохранить в клиенте, событие `client_country_default`; ошибка только если страну выбрать не из чего.

## Волна 1 — Developer: R-03/R-14

Скоуп, тесты и gate — в брифе делегации. Отчёт: `reports/2026-12-04-apikeys-r03-r14-fix.md`.

## Общие ограничения

- Никаких commit/push/deploy, SSH на мастер, systemctl, внешней сети в тестах.
- Секреты не читать в контекст.
- Общий `go test -race ./...` остаётся красным из-за upstream **UP-HY2-01** и `TestAssignValidation` (нужен `/usr/local/etc/xray/config.json`) — это не регрессии пакетов.
- Финальные ворота всех волн: `python3 reports/2026-12-04-final-gates/run_gates.py` (build/vet/staticcheck/tests/race, `-skip TestAssignValidation`, артефакты и `final-gates.json` в том же каталоге). Запускать только на «спокойном» дереве — после завершения правок всех исполнителей.