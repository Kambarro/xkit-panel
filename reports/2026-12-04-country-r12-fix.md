# R-12: публичный rollback страны сообщал откат, которого не было

Дата: 2026-12-04. Исполнитель: Orchestrator. Без commit/push/deploy.

## Симптом (RED)

```
--- FAIL: TestR12CountryRollbackRestoresUnavailableOldCountry
    ответ обещает откат на NL, а в SQLite DE (откат провалился и был проигнорирован):
    {"code":1,"country":"NL","degraded":true,"ok":false,...}
```

`PublicClientCountry` (POST) сначала пишет новую страну через
`ChangeClientCountry` (валидирует «у страны есть включённая нода»), затем делает
`PushAssignment`. При провале назначения откат вызывал тот же
`ChangeClientCountry(prev, 0, "subscription-rollback")` — и валидация **снова**
проверяла доступность прежней страны. Если прежняя нода уже удалена/выключена,
откат возвращал `ErrCountryUnavailable`, ошибка игнорировалась (`_, _ =`), а
ответ продолжал утверждать `country: NL`, тогда как в БД оставалась `DE`.

## Фикс

- `internal/store/country_change.go` — новый `RestoreClientCountry(email, country, code, via)`:
  нормализация `""`/`any` → `any`, запись `clients.country/country_code` без
  проверки доступности и без rate-limit, аудит-событие с `"restore":true`.
  Это отдельная точка именно для откатов: валидация доступности на откате
  концептуально неверна — цель вернуть прежнее состояние.
- `internal/api/public_country.go` — откат через `RestoreClientCountry` с
  сохранённым snapshot'ом (`prev`, `prevCode`). Если откат не удался (ошибка БД),
  ответ честно отдаёт **фактическую** страну из `clients` и текст ошибки, а не
  обещанную.

## Проверки

- RED: тест падал на исходном коде (вывод выше).
- GREEN: `go test ./internal/api -run 'TestR12CountryRollback' -count=1` — PASS.
- Регрессии: `go test ./internal/api ./internal/store -run 'TestR12|TestPublicCountry|TestCountry|TestClientCountry' -race -count=1` — PASS (api 4.3s, store 3.4s), DATA RACE нет.
- `go build ./...` — PASS, файлы прогнаны `gofmt`.

## Ограничения

- Откат не перепроверяет, что у прежней страны есть живая нода: клиент вернётся
  на недоступную страну и получит failover по базовому правилу (by design —
  это ровно та семантика, что описана в скилле: страна = флаг, при отсутствии
  нод работает fallback на лучшую ноду пула).
- Для честного ответа при провале отката используется повторное чтение клиента;
  транзакционной атомарности «ответ ↔ БД» здесь нет (single-node SQLite, запись
  одна) — расхождение возможно только при конкурентной смене страны тем же
  клиентом.