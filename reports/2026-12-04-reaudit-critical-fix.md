# Reaudit Critical — исполнение (Developer, 2026-12-04)

Зона: internal/api, internal/bot, internal/subscription, internal/antifilter,
internal/routing, cmd/panel/web (+ internal/tunnel, internal/backup,
internal/balancer, internal/tgproxy, internal/xray — где A-07/A-08 и общий
application-service этого потребовали). Backup-ветка: `backup/pre-reaudit-critical-fix` @ 710a57b.

## A-01 — Xray игнорирует MTU ✅ подтверждён, исправлен
- Проверено через pinned `infra/conf`: SocketConfig не имеет поля `mtu` (есть
  `tcpMaxSeg`); HysteriaConfig не имеет `udpMTU`. Поля молча дропаются ядром.
- TCP-транспорты (TCPReality/XHTTPReality/WSTLS/GRPCTLS) теперь пишут
  `sockopt.tcpMaxSeg = MTU-40` (IPv4). Hysteria2 (UDP) не пишет sockopt/udpMTU.
- `verifyConfigMTU`/`masterOutboundMTU` переведены на tcpMaxSeg. reapplyNodeTunnel
  и applyTransport/replaceMasterOutbound пропускают MTU-verify для Hysteria2.
- Событие «mtu ok» теперь честное: для Hysteria2 — warn «MTU не применяется».
- Тест `internal/tunnel/mtu_schema_test.go` декодирует generated streamSettings
  через реальные conf-структуры Xray (не JSON readback).

## A-02 — backup не finalized ✅ подтверждён, исправлен
- `internal/backup/backup.go`: tar/gzip/file Close явно ДО success/retention/TG.
  При ошибке — архив удаляется, ошибка возвращается. O_EXCL вместо O_TRUNC.
- Тест `backup_a02_test.go`: читает архив ВНУТРИ tgSend-callback, требует io.EOF
  (не любой err), валидирует panel.db.

## A-25 — busy WAL ✅ подтверждён, исправлен
- `walCheckpoint()`: QueryRow + проверка busy==0, retry с backoff (было Exec
  без чтения row). Тест с удержанной read-транзакцией.

## A-03 — bot create не выдавал runtime-доступ ✅ подтверждён, исправлен
- Новый общий service `ProvisionClientAccess` (syncInboundUsers + AWG peer +
  PushAssignment). API createClient и бот зовут его. При провале — откат строки.
- Тесты: live xray AddUser проверяется через HandlerService (internal/api),
  bot-wiring + rollback (internal/bot).

## A-04 — bot delete не отзывал доступ ✅ подтверждён, исправлен
- `RevokeClientAccess` (RemoveUser из всех inbound + AWG RemovePeer + assignments).
  Бот и API зовут его ДО DELETE clients. Тест: live юзер исчезает из inbound.

## A-05 — Happ/INCY antifilter без blocked-list ✅ подтверждён, исправлен
- `routing.DomainTokens`: blocked-домены сливаются в ProxySites Happ/INCY
  deeplink'ов (cmd/panel/main.go). Тест декодирует deeplink и проверяет маркер.

## A-06 — VMess/SS ломаются в structured-форматах ✅ подтверждён, исправлен
- SS parse: host вычисляется после отделения userinfo@ (был userinfo@host).
- Clash: добавлены ветки VMess (uuid/cipher) и SS (cipher/password).
- sing-box: добавлены ветки VMess (type/uuid/security) и SS (type/method/password).
- Тесты: SS server clean, Clash YAML валиден, sing-box JSON поля, Xray SS address.

## A-07 — fallback ставит rules после catch-all ✅ подтверждён, исправлен
- `internal/balancer/controller.go`: при ошибке routingSnapshot НЕ делаем
  RemoveUserRule+AppendRules (ShouldAppend=true). Live-набор сохранён,
  error event, возврат. Тест: live rules count неизменен, event создан.

## A-08 — tgproxy стартует без SOCKS ✅ подтверждён, исправлен
- `Manager.Apply`: при enabled && socks=="" → ErrNoSocksCascade (direct-fallback
  отключён). Enable-API возвращает degraded (enabled сохранён в БД, OnSwitch
  поднимет). `RestartWithSocks` возвращает error. Тесты: guard + persist settings.

## A-22 — purge удаляет данные при провале архива ⚠️ вне зоны
- uninstall.sh — не в зоне Developer (shell-скрипт). Оставлен Orchestrator.

## Качество
- `go build/vet ./...` PASS, `staticcheck ./internal/...` 0 замечаний,
  `go test ./... -count=1` PASS (все пакеты). Новые тесты прошли под `-race`.
- go.mod: yaml.v2 переведён в direct (A-36, побочный эффект теста A-06).
