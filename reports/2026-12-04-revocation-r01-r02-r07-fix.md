# Пакет «Отзыв доступа + бот»: R-01, R-02, R-07

Дата: 2026-12-04. Исполнитель: Orchestrator. Ветка рабочая, без commit/push/deploy.
Репро-источник: `reports/2026-12-04-followup-review/repro/internal/api/orchestrator_review_test.go.txt`.
План волн: `reports/2026-12-04-package-plan.md`.

## Что было сломано (подтверждено RED-прогоном)

```
--- FAIL: TestR01HysteriaDeleteActuallyRevokes
    DELETE returned 200 and removed DB client but Hysteria live user STILL EXISTS
--- FAIL: TestR01HysteriaDisableActuallyRevokes
    disable returned 200 and enabled=false but Hysteria live user STILL EXISTS
--- FAIL: TestR02DeleteAbortsOnRevokeFailure
    failed revoke: API=200 DB_client_exists=false live_user_exists=true; deletion must not claim success
--- FAIL: TestR07BotCreateWorksWithCascade
    bot create fails on cascade master: доступ не выдан: каскад включён (1 нод) — country обязателен
```

Корневые причины:

- **R-01.** `syncHysteria2Access` собирал `clients[]` из `EnabledClients()`. И при `DELETE`, и при `enabled=false` строка клиента в БД на момент пересоздания inbound ещё `enabled=1` (запись идёт после revoke) → клиент возвращался в `clients[]`, доступ оставался живым.
- **R-02.** `deleteClient` (и бот `doDelete`) логировали `warn` при ошибке revoke и продолжали `DELETE FROM clients` + `200 OK`.
- **R-07.** `ProvisionClientAccess` требовал `country` при `nodeCount>0`, а бот страну не спрашивает и создавал клиента с пустой страной → создание всегда падало на каскаде.

## Что изменено

1. `internal/api/hysteria2.go:115-172` — reconcile вынесен в `syncHysteria2AccessOverrides(ctx, ib, overrides map[string]bool)`; `syncHysteria2Access` — тонкая обёртка с `nil` (старые вызовы не меняются).
   - `overrides[email]=false` — принудительно убрать клиента (revoke/disable обгоняют запись БД);
   - `overrides[email]=true` — принудительно добавить (включение: строка ещё `enabled=0`; это был скрытый обратный баг, тестом не покрывался, исправлен тем же механизмом);
   - `nil` — чистое состояние БД, как раньше.
2. `internal/api/client_provision.go:81` — revoke hy2 передаёт `{email:false}`.
3. `internal/api/clients_manage.go:79` — `toggleClient` передаёт `{email: body.Enabled}`; при `enabled=false` клиент убирается из `clients[]`.
4. `internal/api/clients_manage.go:22-28` — `deleteClient`: ошибка revoke → событие `error`, `500 revoke failed`, строка НЕ удаляется (fail-closed, повтор безопасен).
5. `internal/bot/handlers.go:283-292` — бот `doDelete`: ошибка revoke → событие `error`, сообщение «Пользователь не удалён, повторите», строка не удаляется.
6. `internal/api/client_provision.go:30-49,113-131` — при каскаде и пустой стране выбирается страна по умолчанию (`defaultCascadeCountry`: `health='alive'` приоритетнее, затем `priority`, `id`), сохраняется в клиента (`country`, `country_code`), событие `client_country_default`. Отказ только если ни у одной включённой ноды нет страны.

## Проверки

- RED: 4/4 FAIL на исходном коде (вывод выше).
- GREEN: `go test ./internal/api -run 'TestR01|TestR02|TestR07' -count=1 -v` — 4/4 PASS.
- `go build ./...` — PASS; `go vet ./internal/api ./internal/bot` — PASS.
- `/home/hermes/go/bin/staticcheck ./internal/api ./internal/bot` — exit 0.
- `-race`, с существующими смежными тестами: `go test ./internal/api -run 'TestR01|TestR02|TestR07|TestHysteria|TestHy2|TestClient' -race -count=2` — PASS (19.5s), DATA RACE нет.

## Ограничения и известные вещи

- Поведение изменилось намеренно: удаление при недоступном Xray теперь возвращает 500 и оставляет клиента — это требование аудита (не рапортовать «удалён» при живых кредах). После восстановления связи удаление проходит.
- `RevokeClientAccess` по-прежнему best-effort для «not found/already» — идемпотентность сохранена.
- AWG-пир удаляется в revoke; при провале hy2-шага он уже мог быть снят — повторный delete идемпотентен.
- Дефолтная страна не подменяет явный выбор в API: `createClient` валидирует страну до записи, автоподстановка работает только там, где строка уже создана без страны (бот).
- Общий `go test -race ./...` остаётся красным из-за upstream **UP-HY2-01** и `TestAssignValidation` (нужен `/usr/local/etc/xray/config.json`) — к этому пакету отношения не имеют.