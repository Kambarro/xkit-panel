# R-13 (часть 1): proxy-правила в Xray-JSON подписке

Дата: 2026-12-04. Исполнитель: Orchestrator. Решение владельца: «1» (без sing-box).
Без commit/push/deploy.

## Дефект

`routing.XrayRules` (internal/routing/routing.go) эмитил только block/direct и
домены/IP. `proxy_sites` и `proxy_ip` молча выбрасывались. В `XrayJSONRouting`
после клиентских правил идёт серверный RU-direct, включая `regexp:.*\.ru$`,
`regexp:.*\.su$`, `regexp:.*\.xn--p1ai$` и `geoip:ru` (internal/subscription/formats.go).
Итог: клиент помечал `domain:example.ru` или российский IP как proxy — подписка
всё равно вела их напрямую. В Happ/Clash эти же списки работали, то есть выбор
клиента тихо игнорировался только в Xray-формате.

## Фикс

- `routing.XrayRules`: после block/direct добавляются правила для `proxy` (domain)
  и `pip` (ip) с маркером `outboundTag = routing.XrayProxyTag`
  (`"__xkit_proxy__"`). Маркер нужен потому, что реальный тег прокси (первый link
  или клиентский балансер `auto-balancer`) известен только генератору.
- `subscription.xrayJSONBuild`: `useBalancer` вынесен в переменную; перед
  `filterXrayRules` маркер заменяется на `balancerTag: auto-balancer` (если
  балансер включён) либо на тег первого прокси-аутбаунда. Порядок правил
  сохранён: клиентские (block → direct → proxy) идут ДО RU-direct.
- `subscription.xrayJSONAntifilterBuild`: в инверсии (GlobalProxy=false, antifilter)
  маркер заменяется на alias `proxy-first`; карта клонируется, чтобы не мутировать
  `extraRules` вызывающего. Маркер в готовый JSON не попадает ни в одном пути.

## Тесты (TDD)

RED (до фикса):

```
--- FAIL: TestR13XrayJSONProxyRulesPrecedeRUDirect
    proxy-правило index=0 идёт в outboundTag="__xkit_proxy__", ожидался прокси-тег "Reality"
```
(до добавления proxy-правил в `XrayRules` тест падал на «proxy_sites потерян»)

GREEN:

```
--- PASS: TestR13XrayJSONProxyRulesPrecedeRUDirect
--- PASS: TestR13AntifilterXrayProxyRulesUseAlias
```

Контракты, которые закреплены тестами:
1. proxy-domain и proxy-IP правила присутствуют в `routing.rules`;
2. оба стоят **раньше** правила `regexp:.*\.ru$` (иначе RU-direct перебивает);
3. оба указывают на реальный прокси-тег (первый outbound), маркер не утекает;
4. в antifilter-инверсии цель — `proxy-first`, правило не теряется.

## Проверки

- `go build ./...` — PASS.
- `go test ./internal/subscription ./internal/routing -count=1` — PASS
  (subscription 12.6s, routing 0.006s) — существующие генераторы (Clash, sing-box,
  Happ/INCY deeplink, antifilter) не сломаны.

## Что осталось по R-13

Часть 2 (sing-box: inline-инъекция клиентских правил) НЕ делалась — по решению
владельца. Там по-прежнему нет ни base, ни custom правил: sing-box собирается из
rule-set провайдеров antifilter + жёстко зашитых `.ru/.su/.рф`. Для `domain:`/`ip:`
токенов инъекция возможна (`domain_suffix`/`ip_cidr`), для `geosite:`/`geoip:` —
нет (rule-set, а не geosite.dat) — это документированное ограничение.