# XKIT Panel — независимый повторный аудит

**Дата:** 2026-12-04  
**База:** HEAD `68fbec6` (1.2.2) + незакоммиченное рабочее дерево 1.2.3/1.2.4  
**Режим:** исходники не редактировались; отдельные repro-проверки сделаны через `/tmp` и Go overlay  
**Метод:** три независимых ревью текущего кода + ручная проверка находок + build/vet/test/race/staticcheck

> Во время аудита Developer активно исправлял MTU/AWG. Промежуточные падения, которые были исправлены и перестали воспроизводиться, исключены. Ниже — проблемы, оставшиеся в последнем прочитанном дереве. Номера строк соответствуют этому снапшоту; при дальнейших правках ориентир — имя функции.

## 1. Итог

| Severity | Количество |
|---|---:|
| 🔴 Critical | 8 |
| 🟠 High | 18 |
| 🟡 Medium | 8 |
| ⚪ Low | 2 |
| **Всего** | **36** |

**Главный вывод:** зелёные `go build`, `go vet`, обычные тесты и `staticcheck` не означают готовность. Часть тестов подтверждает лишь запись JSON, но не его восприятие Xray; failure-ветки и альтернативные пути (bot, Happ/INCY, VMess/SS) покрыты недостаточно.

### Порядок разбора перед релизом

1. A-01 — Xray фактически игнорирует MTU.
2. A-02 — Telegram-backup повреждён; A-22/A-25 — backup/purge также небезопасны.
3. A-03/A-04 — bot create/delete не меняет runtime-доступ.
4. A-05/A-06 — antifilter Happ/INCY и VMess/SS подписки.
5. A-07/A-08 — fail-open маршрутизации и TG-proxy.
6. Затем restart/revoke/atomicity (A-09…A-21) и остальные.

---

## 2. Critical

### A-01. Xray отбрасывает MTU на всех Xray-туннелях, а readback ошибочно подтверждает успех

**Места:**
- `internal/tunnel/tunnel.go:104-116` — `NodeInbound`;
- `internal/tunnel/tunnel.go:161-172` — `MasterOutbound`;
- `internal/api/mtu.go:370-389` — `verifyConfigMTU`;
- pinned Xray: `infra/conf/transport_sockopt.go:45-66`, `infra/conf/transport_method.go:764-769`.

Генератор пишет `streamSettings.sockopt.mtu` и `hysteriaSettings.udpMTU`. В используемой версии Xray таких полей нет: есть `tcpMaxSeg`/`customSockopt`, а Hysteria принимает `version/auth/udpIdleTimeout/masquerade`. Незнакомые поля JSON игнорируются без ошибки. TCP REALITY, XHTTP, WS, gRPC и Hysteria2 затронуты; отдельный AWG TUN/netstack MTU — нет.

**Независимое воспроизведение через pinned `infra/conf`:**
```text
decode error: nil
sockopt: TCPMaxSeg=0 CustomSockopt=0
hysteria parsed config: {Version:2 Auth: UdpIdleTimeout:0 ...}
hysteria built: udp_idle_timeout:60; error: <nil>
```

Следовательно, новые readback-тесты доказывают только присутствие поля в файле, но не применение MTU ядром.

**Предложение:** не подменять MTU на MSS механически. Для TCP определить корректную семантику `tcpMaxSeg = MTU − заголовки`; для Hysteria2 найти реально поддерживаемый механизм либо честно пометить регулировку неподдерживаемой. Добавить тест через `infra/conf.Build`, а не только JSON readback.

### A-02. Telegram получает backup до завершения tar/gzip/file — архив не finalized

**Места:**
- `internal/backup/backup.go:95-99` — все `Close` только deferred;
- `internal/backup/backup.go:160-176` — success/retention/`tgSend` до этих `Close`;
- `internal/backup/backup_test.go:27-33` — любая ошибка `tr.Next()` принимается за конец архива.

TG-callback выполняется до tar terminator, gzip CRC/footer и финального flush. Success event и `backup_last` также ставятся до возможной ошибки финального закрытия.

**Независимое воспроизведение:** временный overlay-тест читает архив внутри `tgSend`:
```text
Telegram callback received unfinalized archive: unexpected EOF
```

**Предложение:** явно закрыть `tw → gz → f` ровно один раз до success/retention/TG и проверить каждую ошибку; deferred cleanup оставить только как защиту на ранних ошибочных выходах. Тест обязан требовать именно `io.EOF` и валидировать архив внутри callback.

### A-03. Bot создаёт пользователя только в SQLite — подписка выдана, но runtime-доступ не provisioned

**Места:**
- `internal/bot/handlers.go:217`, `:224-250` — успех после `UpsertClient`;
- эталонный полный путь: `internal/api/manage.go:82-95`.

Bot не вызывает `syncInboundUsers`, `ensureAWGPeer`, `PushAssignment`. VLESS/Hysteria credentials отсутствуют в live inbound до постороннего restore/restart; назначение ноды также не создаётся. При этом администратор получает «Пользователь создан» и кнопку подписки.

**Предложение:** вынести создание в общий application-service и вызывать его из API и bot; не дублировать частичную реализацию. Добавить поведенческий тест: после bot create реальный auth + assignment + AWG peer.

### A-04. Bot удаляет строку клиента, но не отзывает существующий доступ

**Места:**
- `internal/bot/handlers.go:262-268` — только `DELETE FROM clients`;
- полный путь: `internal/api/clients_manage.go:17-50`.

Не выполняются `RemoveUser`, Hysteria access rebuild, AWG `RemovePeer`, удаление assignments и `SyncRules`. Удалённые credentials могут продолжать работать после сообщения «Пользователь удалён»; AWG peer остаётся сиротой.

**Предложение:** тот же общий service для delete, с проверкой фактического revoke. Нужен regression-тест «был реальный auth → bot delete → auth запрещён», а не только проверка отсутствия строки в БД.

### A-05. Happ/INCY antifilter не содержит сам blocked-list — заблокированные сайты идут direct

**Места:**
- `internal/api/antifilter_sub.go:27-33` — `BlockedDomains` заполняется;
- `cmd/panel/main.go:506-508` — Happ получает только Direct/Proxy/Ads;
- `cmd/panel/main.go:578-582` — то же для INCY.

`AntifilterSubscriptionRules` возвращает `BlockedDomains`, но в обоих deeplink-вызовах это поле не передаётся. При `GlobalProxy=false` отсутствующий blocked-domain попадает под direct catch-all. Clash/sing-box/Xray JSON используют providers/inline-механизмы и этой конкретной ошибкой не затронуты.

**Предложение:** передать blocked-домены в `ProxySites` antifilter-deeplink (с учётом семантики INCY) и добавить тест, который декодирует готовый deeplink и проверяет реальный маркер из `.dat`, а не только отсутствие пустых групп.

### A-06. Встроенные VMess и Shadowsocks ломаются в structured subscription formats

**Места:**
- `internal/subscription/formats.go:122-142` — SS address вычисляется до удаления `userinfo@`;
- `internal/subscription/formats.go:186-220` — Clash: нет веток VMess/SS credentials;
- `internal/subscription/formats.go:291-336` — sing-box: для VMess/SS не ставится даже `type`;
- `internal/subscription/formats.go:435-438` — Xray использует уже неправильно разобранный SS server.

Результат: Clash VMess не получает UUID/security, Shadowsocks — cipher/password; sing-box выдаёт неполные outbounds; Xray SS может получить address вида `base64-credentials@host`. VMess в Xray JSON имеет отдельную корректную ветку — проблема не во всех комбинациях одинакова.

**Предложение:** сначала нормализовать `userinfo@host:port`, затем парсить credentials и host независимо. Для каждого built-in протокола × каждый формат нужен schema/functional test обязательных полей; текущие routing-тесты это не проверяют.

### A-07. Fallback `syncAllRules` заведомо ставит per-user rules после catch-all и оставляет дубликаты

**Места:**
- `internal/balancer/controller.go:764-785` — fallback после ошибки snapshot;
- `internal/xray/client.go:188-196`, `:215-225` — `ShouldAppend=true`.

При ошибке чтения/парсинга config код удаляет только assignment tags и вызывает `AppendRules`. Существующий catch-all остаётся раньше appended per-user rules, поэтому клиент идёт direct с мастера. Старые `ads:`/`afpd:`/`afpi:`/`apd:`/`api:` не удаляются и могут вызвать `duplicate ruleTag`; это видно и в тестовых логах. Файл и live state расходятся.

**Предложение:** при недоступном snapshot не выполнять destructive/заведомо неправильный fallback. Оставить прежний live set, создать error event и повторить позже. Любой recovery должен сохранять инвариант «per-user перед catch-all».

### A-08. TG-proxy стартует напрямую, пока SOCKS ещё не поднялся или недоступен

**Места:**
- `internal/api/tgproxy_api.go:38-54`, `:103-115`, `:144-156`;
- `internal/tgproxy/manager.go:93-100`, `:127-170`.

`InitTGProxy` запускает асинхронный SSH-туннель и сразу передаёт `SocksAddr()` в `Apply`. До готовности туннеля адрес пуст; `buildConfig` пишет `proxies = []`, но процесс всё равно стартует. Enable API имеет тот же fail-open путь. Это нарушает заявленный дизайн «SOCKS5 каскад через живую ноду» и может раскрыть исходящий IP мастера.

**Предложение:** при включённом прокси и обязательном каскаде не стартовать без SOCKS; вернуть 503/degraded и запускать только из `OnSwitch` с непустым адресом. Если direct fallback намеренно разрешён — сделать это явной настройкой с предупреждением, не молчаливым состоянием гонки.

---

## 3. High

### A-09. Предсказуемый `nodeID` может перезаписать существующую ноду

**Места:** `internal/api/provision.go:156-169`; `internal/store/store.go:113-119`.

ID = `node-<country>-<unixTime % 10000>`, а запись — upsert. Две ноды одной страны в одну секунду гарантированно сталкиваются; коллизии повторяются каждые 10000 секунд. Вторая перезаписывает host/tunnel metadata первой, обе provisioning-задачи используют один ID, outbound/rules повреждаются.

**Предложение:** crypto-random UUID или достаточно длинный random suffix + `INSERT` без upsert для создания и обработка конфликта повторной генерацией.

### A-10. Ошибка restart/readiness всё ещё завершается успешным apply

**Места:** `internal/api/xray_restart.go:17-47`; `internal/api/master_config.go:85-89`; `cmd/agent/xray.go:103-120`.

На мастере `restartXrayAndSync` только логирует ошибку и ничего не возвращает; `rewriteMasterOutbound` поэтому возвращает nil даже при незапущенном Xray. Агент игнорирует ошибку `systemctl restart`: если старый процесс остался active, последующий `is-active` принимается за применение нового файла.

**Предложение:** возвращать ошибку из restart/reconnect/restore и не выдавать ok без подтверждения, что новый процесс загрузил новый конфиг. На агенте обязателен rollback при самом restart failure, а не только при inactive.

### A-11. Смена транспорта не атомарна и оставляет split-brain при ошибке мастера

**Место:** `internal/api/node_transport.go:136-176`.

Сначала меняются node config и `nodes.tunnel/tunnel_cfg`, останавливается AWG; только затем `replaceMasterOutbound`. Если чтение/запись/restart мастера падает, функция возвращает ошибку, но не восстанавливает прежние node config и DB. Нода и БД уже на новом транспорте, мастер — на старом.

**Предложение:** сохранить полный прежний снапшот обеих сторон и откатывать node/DB/AWG при любой ошибке до финального commit; success событие только после обеих проверок.

### A-12. Разные writers `config.json` теряют изменения друг друга несмотря на atomic rename

**Места:** `internal/api/master_config.go:63-89`; `internal/balancer/controller.go:759-764` и `applyRoutingRules`.

`rewriteMasterOutbound` и `applyRoutingRules` независимо выполняют read-modify-write всего config без общего mutex. Два writer читают один снапшот, меняют разные части и атомарно переименовывают свои файлы; последний затирает изменение первого. Можно потерять outbound ноды или routing rules.

**Предложение:** единый `masterConfigMu` на весь цикл «прочитать → изменить → записать → перечитать» для всех writers. Atomic file replace оставить, но не считать его сериализацией транзакции.

### A-13. Периодический sync или второй survey удаляет live-only survey rule активного замера

**Места:** `internal/api/node_survey.go:392-418`, `:427-466`; `internal/balancer/controller.go:787`, `:832-855`.

Survey вставляет временное правило только в live Xray и отпускает `rulesMu` на время benchmark до 35 секунд. Следующий sync строит полный набор из config, где этого правила нет, и делает `ReplaceRules`. Survey B также может стереть survey A. Замер падает или измеряет direct/catch-all вместо ноды.

**Предложение:** хранить активные survey rules в общем rule builder либо сериализовать survey и full sync на весь lifetime временного правила; для разных нод нужен глобальный реестр, не только per-node lock.

### A-14. Fail-closed precheck не покрывает `AllAssignments`; ошибка чтения стирает per-user rules

**Место:** `internal/balancer/controller.go:585-597`, `:647`, `:759-789`.

Ошибки чтения nodes/client проверяются, но `assigns, _ := c.store.AllAssignments()` игнорируется. При ошибке именно этого запроса `userPB` пустой: sync персистит пустой набор и `ReplaceRules` удаляет действующие per-user rules.

**Предложение:** проверять ошибку assignments до любых config/gRPC мутаций и abort с error event. Аналогично проверить остальные обязательные входы rule builder.

### A-15. Идемпотентный `Assign`: remove уже удалил старое правило, add может не восстановить его

**Места:** `internal/balancer/balancer.go:170-195`; `internal/balancer/controller.go:874-885`.

При том же `ruleTag` результат remove игнорируется, затем `AddUserRule` может вернуть ошибку. SQLite assignment не меняется и `PushAssignment` не запускает sync; reevaluation может считать sticky назначение оптимальным и пропустить исправление. Даже успешный `AddUserRule` временно append-ит после catch-all до следующего full sync.

**Предложение:** не использовать remove+append для sticky mutation. Полный ordered `ReplaceRules` с rollback либо гарантированный repair при ошибке; reconcile не должен полагаться только на changed assignment.

### A-16. `RulesMissing` видит только полный ноль, но не частичный/неправильный drift

**Места:** `internal/balancer/controller.go:522-566`; `internal/xray/client.go:150-167`.

`expected` используется только для проверки `expected == 0`; healing срабатывает лишь при `CountUserRules() == 0`. Если удалено одно из нескольких правил, остались только `ads:` или rule указывает на неправильную ноду — счётчик положительный и самолечения нет.

**Предложение:** сравнивать ожидаемый набор `(ruleTag,email,outbound)` с фактическим, а не общее количество с нулём. Покрыть тестами partial loss, ads-only и wrong outbound.

### A-17. Disable/revoke фиксирует `enabled=0`, даже если live-доступ не удалён

**Места:** `internal/api/inbound_toggle.go:70-82`; `internal/api/clients_manage.go:79-110`; `internal/balancer/controller.go:500-514`.

`RemoveInbound`/`RemoveUser` ошибки логируются или игнорируются, после чего DB и API сообщают успешное отключение. При transient gRPC failure listener/user остаётся активным. Client toggle дополнительно не пересобирает routing, а watcher не гарантирует удаление лишних live users.

**Предложение:** ошибку revoke возвращать и не коммитить disabled state как успешный; либо ввести явное `revoke_pending` с гарантированным retry/reconcile фактических users/inbounds, включая Hysteria/AWG.

### A-18. Без agent token `GET /tunnel` раскрывает AWG private/preshared keys

**Места:** `cmd/agent/main.go:71-81`; `cmd/agent/tunnel.go:35-44`; `internal/amnezia/server.go:215-226`.

Fail-closed фикс запрещает только mutating methods, но разрешает GET на все endpoints, не только metrics/info. `GET /tunnel` возвращает полный `IpcGetOperation`, где AWG implementation выводит `private_key` и peer `preshared_key`. Loopback уменьшает область, но не заменяет token/FS permissions: локальный пользователь или forwarded connection получает ключи.

**Предложение:** без token разрешить только явный allowlist безопасных handlers; `/tunnel` всегда требует token. В статус возвращать sanitized DTO без UAPI key material.

### A-19. Параллельные agent config apply используют общие temp/backup файлы без сериализации

**Место:** `cmd/agent/xray.go:83-120`.

Каждый запрос пишет `/tmp/xray-cfg-validate.json` и один `.bak`, затем restart/rollback. Request B может перезаписать temp A до валидации: A проверит B, а установит A. Переплетённые backup/restart/rollback могут восстановить чужой прежний конфиг.

**Предложение:** один mutex на весь validate→backup→write→restart→check→rollback; temp через `os.CreateTemp`. Добавить concurrent apply regression test.

### A-20. `POST /tunnel start` читает `awgSrv` после unlock — возможны panic и чужой pubkey

**Место:** `cmd/agent/tunnel.go:56-66`, `:86-90`, `:96-140`.

`startAWGTunnel` отпускает `awgMu`, затем handler вызывает `awgSrv.PubKey()`. Concurrent stop может присвоить nil → panic; другой start может заменить server → ответ с неправильным ключом.

**Предложение:** вернуть server/pubkey из `startAWGTunnel` как локальный результат либо читать pointer и pubkey под одним lock; добавить concurrent start/stop тест под `-race`.

### A-21. `mtg-multi Apply` возвращает success, даже если процесс уже завершился

**Место:** `internal/tgproxy/manager.go:149-170`; callers `internal/api/tgproxy_api.go:103-115`, `:144-156`.

После `cmd.Start` есть только sleep 1.5s и безусловный nil. Bad config/занятый bind port могут завершить процесс за это время; waiter уже выставит `running=false`, но API сохранит enabled и вернёт ok.

**Предложение:** после запуска select на `done` и readiness/probe; ошибку `Wait` сохранять и возвращать. Убрать sleep как единственную проверку готовности.

### A-22. `uninstall --purge` удаляет данные даже при провале страховочного архива

**Место:** `uninstall.sh:81-87`.

`tar ... || true` подавляет disk-full/I/O/permission error; затем `rm -rf "$DATA_DIR"` выполняется безусловно, а сообщение называет несуществующий/частичный файл страховочной копией.

**Предложение:** при ошибке tar немедленно `exit 1` до удаления; проверить существование и непустой размер архива, желательно `tar -tzf`. Не печатать success до проверки.

### A-23. Provisioning завершается `done`, даже если master outbound не установлен

**Места:** `internal/api/provision.go:460-476`; `internal/api/provision_status.go:39-42`.

`addMasterOutbound` пишет error event и возвращает void; caller затем безусловно `provisionSetDone`. Polling показывает успешное завершение с пустым error, хотя нода не подключена к мастеру.

**Предложение:** возвращать error из `addMasterOutbound` и переходить в failed/`provisionSetError`; `done=true` только после master+node verification.

### A-24. Owner default/client custom routing непоследовательно доходит до форматов

**Места:** `cmd/panel/main.go:497-507`, `:521-556`; `internal/routing/routing.go:190-206`.

Happ строит merged base всегда; Clash/Xray получают owner default только в ветке `custom && allowed`. Sing-box вообще не получает custom-rule argument. `XrayRules` принимает proxy/proxy-IP, но не сериализует их, поэтому proxy override не может победить matching direct.

**Предложение:** единый normalized routing model для всех генераторов. Матричный тест: owner-only/custom/allowed=false × Happ/INCY/Clash/sing-box/Xray, включая direct+proxy конфликт.

### A-25. Busy WAL checkpoint не распознаётся — backup может не содержать свежие commits

**Место:** `internal/backup/backup.go:83-86`, `:113-115`.

`PRAGMA wal_checkpoint(TRUNCATE)` возвращает result row с `busy/log/checkpointed`; contention не обязательно является `Exec` error. Код row не читает, а в архив кладёт только `panel.db`, без `-wal`. При busy backup помечается успешным, хотя свежих данных может не быть.

**Предложение:** `QueryRow` и проверка `busy==0`, при busy ошибка/retry; рассмотреть SQLite online backup API или согласованный snapshot. Добавить тест с удерживаемой read transaction.

### A-26. Upstream Xray Hysteria имеет реальный data race в UDP session lifecycle

**Места:** зависимость `github.com/xtls/xray-core/transport/internet/hysteria/conn.go:189-195`, `:216-238`; триггер `internal/api/toggle_enabled_e2e_test.go:51-125`.

`clean()` читает `m.closed` вне lock, `run()` записывает его под lock. Полный `go test -race ./...` дважды поймал одинаковый `DATA RACE` в `TestToggleHy2EnabledPersistE2E`; изолированный тест затем прошёл 6 раз, что указывает на timing-dependent flake, а не отсутствие проблемы.

**Предложение:** зафиксировать upstream issue/patch: чтение `closed` под `RLock` либо atomic. Не подавлять race как будто это тестовая проблема; обновление Xray проверять на reconnect/Hysteria suite.

---

## 4. Medium

### A-27. `POST /api/routing/mode` частично применяется до завершения валидации

**Место:** `internal/api/routing_mode.go:35-96`.

Mode сохраняется и success event пишется до валидации Always/DNS. Если позднее поле невалидно, клиент получает 400, но DB уже изменена, а финальный `SyncRulesNow` пропущен: live routing остаётся старым.

**Предложение:** сначала нормализовать и валидировать весь request, затем одним commit применять и синхронизировать; ошибка не должна оставлять частичный success event.

### A-28. Public country change возвращает `ok:true` после ошибки assignment

**Места:** `internal/api/public_country.go:73-92`; `internal/store/country_change.go:49-54`.

Country уже записана и `country_change/ok` создан до `PushAssignment`. При ошибке назначения handler лишь добавляет warning и возвращает успех: страница показывает новую страну, трафик может идти через прежнюю.

**Предложение:** rollback country либо явный `ok:false/degraded` с причиной и фоновым repair; success event перенести после фактического apply.

### A-29. Default-routing API принимает пустые условия и генерирует malformed rules

**Места:** `internal/api/default_routing.go:14-24`; `internal/routing/routing.go:163-176`, `:190-206`.

`direct_sites:[""]` сохраняется без валидации. Happ/INCY могут получить `DirectSites:[""]`, Clash — `DOMAIN-SUFFIX,,DIRECT`; Xray filter проверяет длину slice, но не пустые элементы.

**Предложение:** TrimSpace + reject blank tokens и типовая валидация domain/IP/geosite на API boundary; генераторы дополнительно фильтруют пустые элементы.

### A-30. Ошибка HWID validation fail-open на публичной подписке

**Места:** `cmd/panel/main.go:443-458`; `internal/store/devices.go:60-69`.

`RegisterDevice` отклоняет слишком длинный/недопустимый HWID ошибкой, но handler блокирует только `derr == nil && !allowed`. При ошибке подписка отдаётся, обходя device-limit enforcement.

**Предложение:** любую ошибку регистрации отклонять 400/403; отсутствие HWID оставить отдельным legacy-решением, не смешивать с malformed HWID.

### A-31. Изменение default node MTU не применяется к существующим наследующим туннелям

**Место:** `internal/api/mtu.go:45-59`.

`/api/mtu/default` меняет настройку и сразу возвращает ok, но не вызывает reapply для нод с `nodes.mtu=0`. Их master/node configs остаются прежними до посторонней операции. После исправления A-01 это станет видимым функциональным расхождением.

**Предложение:** batch-reapply всех inheriting nodes с результатом по каждой либо явно документировать «только для будущих применений», не показывая мгновенный эффект.

### A-32. Имена backup имеют миллисекунды и могут перезаписывать друг друга

**Место:** `internal/backup/backup.go:88-91`.

Комментарий обещает наносекунды, но layout `.000` даёт миллисекунды. `Create` не сериализован и открывает путь с `O_TRUNC`: два вызова в одну миллисекунду перезаписывают файл; concurrent writers могут повредить архив.

**Предложение:** mutex на Create + `O_EXCL`, nanoseconds/random suffix. Проверить ручной+scheduled одновременный запуск.

### A-33. Webhook test сообщает `sent:true` до попытки доставки

**Места:** `internal/notify/webhook.go:127-134`; `internal/api/webhook.go:36-43`.

`Test` лишь ставит событие в очередь; worker позже получит DNS/TCP/HTTP ошибку. API уже ответил `{"ok":true,"sent":true}`.

**Предложение:** synchronous test через тот же `send` с реальным status/retry policy либо вернуть `queued:true` и ID, не `sent:true`.

### A-34. MTU probe возвращает успех, даже если все DF-pings failed

**Место:** `internal/api/mtu.go:161-176` (функция probeNodeMTU).

`best` начинается с минимума; нет флага хотя бы одного успешного ping. Недостижимая нода даёт `ok:true`, `path_mtu:1000`, `recommended:1000`.

**Предложение:** отдельно отслеживать успех хотя бы одной пробы; при нуле — ошибка сети, а не рекомендованный MTU.

---

## 5. Low

### A-35. Public custom-routing editor выключен независимо от разрешения владельца

**Место:** `cmd/panel/main.go:493-514`.

`ClientRouting` возвращает `allowed`, но оно игнорируется; `RoutingAllowed:false` захардкожено вопреки соседнему комментарию. API остаётся доступен вручную.

**Предложение:** передать фактическое `rAllowed` и добавить UI test на allowed=true/false.

### A-36. `go.mod` не в tidy-состоянии

**Места:** `go.mod:5-18`, `:64`; `internal/subscription/all_formats_routing_test.go:8`.

Тест напрямую импортирует `gopkg.in/yaml.v2`, но dependency указана indirect. `go mod tidy -diff` предлагает перенести её в direct block; `go.sum` diff нет.

**Предложение:** после завершения текущих правок выполнить `go mod tidy` и повторить build/test. На runtime не влияет.

---

## 6. Независимые проверки

### Команды и результаты

| Проверка | Результат |
|---|---|
| `go build -mod=readonly ./...` | PASS на стабильных снапшотах |
| `go vet -mod=readonly ./...` | PASS |
| `go test -mod=readonly ./... -count=1` | PASS на финальном снапшоте `266f798c…`; промежуточный port flake описан ниже |
| `staticcheck ./...` | PASS, 0 замечаний на проверенном стабильном дереве |
| `go test -race ./... -count=1` | **FAIL только на A-26** в двух полных прогонах; остальные пакеты PASS |
| Новые MTU/AWG regression tests | 7/7 PASS, включая повтор под `-race` |
| `TestToggleOffOnPreservesAuth` | один FAIL из-за занятого `18453`; изолированный повтор PASS, порт свободен |
| `go mod verify` | PASS |
| `go mod tidy -diff` | DIFF только по A-36 |
| `bash -n install.sh uninstall.sh sign-release.sh` | PASS |
| `git diff --check` | PASS |

### Независимые repro

1. **A-01:** через pinned `infra/conf` подтверждено: `mtu`/`udpMTU` декодируются без ошибки и исчезают из built config.
2. **A-02:** через Go overlay без изменения репозитория подтверждено: чтение gzip внутри `tgSend` даёт `unexpected EOF`.
3. **A-26:** два полных race-прогона дают одинаковый стек `udpSessionManager.clean/run`; 6 изолированных повторов PASS означают плавающий тайминг, но не опровергают подтверждённый по коду race.

### Почему тесты не поймали находки

- `verifyConfigMTU` читает map JSON, но не вызывает Xray schema/Build.
- Backup test считает любую ошибку `tr.Next()` нормальным завершением и не проверяет TG-callback.
- Bot tests проверяют state machine, а не фактические create/delete эффекты.
- Routing tests фокусируются на conditionless/catch-all, но не на обязательных полях VMess/SS и не на blocked-list в deeplink.
- Пакеты `firewall`, `logx`, `notify`, `sidecar` не имеют тестов; низкое покрытие у `tgproxy`, `xray`, `cmd/panel`, `bot` оставляет lifecycle/failure paths непроверенными.

## 7. Что проверено и не вызвало замечаний

- `xray.Client.mu` и `rt()/hd()/st()` реально защищают reconnect swap; production callers не читают exported stubs напрямую.
- В просмотренных `rulesMu` call sites нет рекурсивной блокировки; проблема не в mutex reconnect, а в неохваченных writers/temporary-rule lifetime.
- `nodecomm`/tgproxy tunnel: единый `Wait`, идемпотентный stop; прежний double-Wait не воспроизводится.
- Store batch readers возвращают `Scan`/`rows.Err`; проблема A-14 находится в caller, который игнорирует ошибку.
- Для нормализованных входов `ads_block=0`, пустого antifilter и catch-all ordering защитные фильтры работают.
- Отдельный AWG TUN/netstack MTU получает числовое значение; A-01 относится к Xray-туннелям, не к AWG.
- Atomic temp+fsync+rename устраняет partial file и его focused tests проходят; A-12 относится к lost update между транзакциями.
- Временные MTU/AWG падения, исчезнувшие после правок Developer’а, в список не включены.

## 8. Рекомендуемый acceptance gate после исправлений

1. **Schema tests:** каждый generated config прогонять через parser/Build соответствующего ядра; JSON readback оставить только как второй слой.
2. **Behavior tests:** bot/API одинаково создают и отзывают реальный доступ; Happ/INCY/Clash/sing-box/Xray получают эквивалентную routing policy.
3. **Failure injection:** DB error, gRPC error, restart failure, read-only config, busy WAL, occupied port, parallel writers.
4. **Race/concurrency:** полный `go test -race ./...`, concurrent agent apply, AWG start/stop, master config writers, active survey + sync.
5. **Backup drill:** архив внутри TG callback и локальный архив полностью распаковать на чистом стенде; purge при искусственном tar failure не должен удалять данные.
6. После стабилизации дерева повторить полный build/vet/test/staticcheck и live QA всех форматов на реальных клиентах.

## 9. Финальный снапшот проверки

Финальный прогон выполнен на дереве с SHA-256 совокупности Go-файлов:

```text
266f798cd313398947898e7c5507461d50514b60795712bb5134c6bec19dbbff
```

До и после прогона хеш совпал. Результат: `go build` — exit 0, `go vet` — exit 0, `go test ./... -count=1` — exit 0, `staticcheck ./...` — exit 0. Это подтверждает компиляцию и текущие тесты, но не закрывает перечисленные выше поведенческие проблемы и upstream race A-26.
