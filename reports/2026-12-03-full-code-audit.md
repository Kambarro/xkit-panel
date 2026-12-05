# XKIT Panel — Полный аудит кода

**Дата:** 2026-12-03
**Проект:** `github.com/kambarro/xkit-panel` (Go 1.27.3, CGO disabled)
**Режим:** Только чтение
**Объём:** ~115 production `.go` файлов в `cmd/` и `internal/`

---

## Оглавление

1. [Обзор проекта](#1-обзор-проекта)
2. [Сводка находок](#2-сводка-находок)
3. [Критические проблемы (Critical)](#3-критические-проблемы-critical)
4. [Логические ошибки](#4-логические-ошибки)
5. [Проблемы обработки ошибок](#5-проблемы-обработки-ошибок)
6. [Проблемы конкурентности (Concurrency)](#6-проблемы-конкурентности-concurrency)
7. [Утечки ресурсов и misuse](#7-утечки-ресурсов-и-misuse)
8. [Неправильное использование библиотек](#8-неправильное-использование-библиотек)
9. [Проблемы качества кода](#9-проблемы-качества-кода)
10. [Дубликаты функций — точные копии](#10-дубликаты-функций--точные-копии)
11. [Дубликаты функций — почти-идентичные](#11-дубликаты-функций--почти-идентичные)
12. [Повторяющиеся блоки кода](#12-повторяющиеся-блоки-кода)
13. [Рекомендации по консолидации](#13-рекомендации-по-консолидации)
14. [Архитектурные наблюдения](#14-архитектурные-наблюдения)

---

## 1. Обзор проекта

**XKIT Panel** — панель управления VPN-сервером на Go поверх Xray-core. Три бинарника:

| Бинарник | Путь | Назначение |
|---|---|---|
| `panel` | `cmd/panel/main.go` | Основной продукт: HTTP API, веб-интерфейс, балансировщик, gRPC к Xray |
| `agent` | `cmd/agent/main.go` | Лёгкий агент на ноде: метрики, туннели, xray-конфиг (127.0.0.1:9101) |
| `grpc-test` | `cmd/grpc-test/main.go` | Dev/QA инструмент для тестирования gRPC операций |

**17 пакетов в `internal/`:** `store` (SQLite), `api` (HTTP, ~120 маршрутов), `balancer` (sticky-назначения), `xray` (gRPC клиент), `auth` (argon2id), `subscription`, `routing`, `antifilter`, `amnezia` (AmneziaWG), `bot` (Telegram), `tgproxy`, `tunnel`, `sidecar`, `backup`, `firewall`, `notify`, `reality`, `ui` (пустой).

**Зависимости:** chi (роутер), modernc.org/sqlite (pure-Go), xray-core, amneziawg-go, grpc, quic-go, miekg/dns, golang.org/x/crypto.

---

## 2. Сводка находок

| Категория | Critical | Warning | Info | Всего |
|---|---|---|---|---|
| Конкурентность | 1 | 3 | 1 | 5 |
| Логические ошибки | — | 3 | 2 | 5 |
| Обработка ошибок | — | 7 | 2 | 9 |
| Утечки/misuse | — | 1 | 2 | 3 |
| Библиотеки | — | 1 | 2 | 3 |
| Качество кода | — | 3 | 5 | 8 |
| **Дубликаты (точные)** | — | — | — | 7 групп |
| **Дубликаты (почти)** | — | — | — | 11 групп |
| **Повторяющиеся блоки** | — | — | — | 4 группы |
| **Итого** | **1** | **18** | **14** | **33 + 22 группы дубликатов** |

---

## 3. Критические проблемы (Critical)

### C-1. Data race в `xray.Client.Reconnect` — несинхронизированная подмена полей

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/xray/client.go:69-88` (`Reconnect`)
- `/home/hermes/projects/xkit-panel/internal/xray/client.go:64-66` (`ConnBroken`)

**Описание:** `Reconnect()` переприсваивает `c.conn`, `c.Routing`, `c.Handler`, `c.Stats` **без мьютекса**, тогда как балансировщик (`controller.go` — `probeAllNodes`/`reevaluate`/`enforce`/`collectTraffic`) и API-хендлеры конкурентно **читают** эти поля для gRPC-вызовов.

`Reconnect` вызывается из нескольких горутин:
- `internal/api/provision.go:500`
- `internal/api/provision.go:649`
- `internal/api/system.go:224`
- `internal/api/system_update.go:107`
- `internal/api/xray_watch.go:85`

Читатель может увидеть наполовину заменённый `Client` (например, `c.Routing` из нового коннекта, но `c.conn` ещё старый закрытый), что вызывает nil-pointer dereference или gRPC-ошибки "connection is closing". У `xray.Client` нет мьютекса вообще.

**Рекомендация:** Добавить `sync.RWMutex` или `atomic.Pointer[grpc.ClientConn]` + пересоздание service-клиентов под блокировкой.

**Severity:** 🔴 CRITICAL

---

## 4. Логические ошибки

### L-1. Мёртвый DB-запрос в `dashboard`

**Файл:** `/home/hermes/projects/xkit-panel/internal/api/api.go:266` и `:308`

**Описание:** `nodes, _ := s.store.NodesByCountry("")` вызывается, ошибка игнорируется, затем `_ = nodes` выбрасывает результат. Комментарий рядом признаёт, что `NodesByCountry("")` возвращает пустой результат. Мёртвый код, который всё равно бьёт по SQLite при каждой загрузке дашборда.

**Severity:** ⚠️ WARNING

---

### L-2. MTU в `NewClient` вычисляется и выбрасывается (мёртвый код)

**Файл:** `/home/hermes/projects/xkit-panel/internal/amnezia/client.go:46-49` vs `:58-66`

**Описание:** `NewClient` вычисляет `cfg.MTU` в локальную копию `cfg`, но возвращает только `&Client{localIP: cfg.LocalIP}` — MTU нигде не сохраняется. `Start` вынужден заново вычислять MTU (строки 61-66), потому что получает `MTU=0`. Блок MTU в `NewClient` — мёртвый/избыточный.

**Severity:** ⚠️ WARNING

---

### ~~L-3. `auth.ResetPassword` логаутит ВСЕХ пользователей~~ (НЕ БАГ)

**Файл:** `/home/hermes/projects/xkit-panel/internal/auth/auth.go:114-116`

**Описание:** `a.sessions = make(map[string]session)` очищает всю map сессий. По дизайну системы администратор всего один, поэтому сброс всех сессий = сброс сессий целевого пользователя. **Поведение корректно, finding снят.**

---

### L-4. Auth агента обходится, когда токен не задан

**Файл:** `/home/hermes/projects/xkit-panel/cmd/agent/main.go:69-75`

**Описание:** `if token != ""` воротит проверку токена. Если `/etc/xkit-agent/token` отсутствует и `XKIT_AGENT_TOKEN` не задан, все эндпоинты (`/tunnel`, `/xray`, `/doctor`) обслуживаются **без аутентификации**. Смягчается только привязкой к 127.0.0.1, но любой с локальным/SSH-туннель доступом может поднимать/опускать туннели без токена.

**Severity:** ⚠️ WARNING

---

### L-5. `probeNodeUDP` считает любую не-refused ошибку признаком "alive"

**Файл:** `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:188-199`

**Описание:** Финальный `return true, lat` (строка 199) делает так, что любая ошибка чтения, не являющаяся "refused" или timeout, считается "alive". В комментариях признаётся как намеренное ("silence = open"), но это может маскировать реальные сбои (например, ошибки прав доступа) как здоровые.

**Severity:** ℹ️ INFO

---

### L-6. Путаное сообщение об ошибке

**Файл:** `/home/hermes/projects/xkit-panel/internal/api/manage.go:33-34`

**Описание:** `if body.Email == ""` возвращает `"name required"`. Поле называется `Email` (используется как технический идентификатор), а сообщение говорит "name", что является отдельным UI-понятием.

**Severity:** ℹ️ INFO

---

## 5. Проблемы обработки ошибок

### E-1. Игнорирование ошибок `crypto/rand` при генерации токенов/UUID/secret-path

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/auth/auth.go:142` (`rand.Read(tok)` для session token — проигнорировано)
- `/home/hermes/projects/xkit-panel/internal/api/manage.go:397-401` (`randBytes` → `rand.Read` проигнорировано; питает `newUUID` и `subID`)
- `/home/hermes/projects/xkit-panel/cmd/panel/main.go:644` (`randHex` для admin username / secret path — проигнорировано)
- `/home/hermes/projects/xkit-panel/cmd/panel/main.go:608` (fallback на пароль из `time.Now().UnixNano()`)

**Описание:** Если `crypto/rand` не сработает (редко, но возможно при истощении энтропии/fd), это создаст all-zero или предсказуемые значения для security-критичных идентификаторов (session cookies, subscription IDs, admin login, secret URL prefix). Должно быть fatal error.

**Severity:** ⚠️ WARNING

---

### E-2. Игнорирование `sql.Rows.Scan` в загрузчиках balancer/api

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:825` (`allNodes`)
- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:854` (`allClients`)
- `/home/hermes/projects/xkit-panel/internal/api/api.go:342` (`allNodes`)
- `/home/hermes/projects/xkit-panel/internal/api/api.go:441` (`clients` handler)
- `/home/hermes/projects/xkit-panel/internal/api/manage.go:335` (`wizardProtocols` rows.Scan проигнорирован)

**Описание:** Ошибка scan mid-iteration возвращает неполный slice без сигнала. По сравнению с `store.go` (где Scan-ошибки и `rows.Err()` проверяются последовательно), эти дублированные query-хелперы в `api`/`balancer` — небрежны.

**Severity:** ⚠️ WARNING

---

### E-3. `enforce` quota loop игнорирует `rows.Scan` error

**Файл:** `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:373`

**Описание:** `rows.Scan(&email)` — если scan падает, пустой email передаётся в `disableClient`, который запустит `RemoveUser`/`DELETE` на пустой строке. Должен `continue` при ошибке scan.

**Severity:** ⚠️ WARNING

---

### E-4. Игнорирование DB `Exec` ошибок в state-mutating путях

**Файлы (представительные):**
- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:412,424-425,511-512` (renewal enable, disableNode, disableClient)
- `/home/hermes/projects/xkit-panel/internal/api/provision.go:379` (запись `tunnel_cfg` после install)
- `/home/hermes/projects/xkit-panel/internal/api/provision.go:494-495` (heredoc-запись master config + xray restart)
- `/home/hermes/projects/xkit-panel/internal/api/provision.go:560,601`
- `/home/hermes/projects/xkit-panel/internal/api/node_survey.go:214,225,237`
- `/home/hermes/projects/xkit-panel/internal/api/system.go:204-207,220` (`systemctl restart ... .Run()` проигнорировано)
- `/home/hermes/projects/xkit-panel/internal/api/system_update.go:118,248`

**Описание:** Многие из этих путей мутируют `clients`/`nodes`/config и тихо продолжают при DB failure, оставляя store и live Xray-состояние расходящимися.

**Severity:** ⚠️ WARNING

---

### E-5. Ошибка `ssh-keygen` проигнорирована при provisioning

**Файл:** `/home/hermes/projects/xkit-panel/internal/api/provision.go:237`

**Описание:** `exec.Command("ssh-keygen", ...).Run()` — если генерация ключа падает, provisioning продолжается, и последующие SSH-by-key команды тихо проваливаются (файл ключа отсутствует).

**Severity:** ⚠️ WARNING

---

### E-6. Backup игнорирует WAL-checkpoint и большинство ошибок `addFile`

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/backup/backup.go:84` (`PRAGMA wal_checkpoint(TRUNCATE)` проигнорировано — `.db` может быть неполным в архиве)
- `/home/hermes/projects/xkit-panel/internal/backup/backup.go:115,124,131,136` (`addFile` для config/TLS/tunnel.env проигнорировано — отсутствующие файлы создают тихо-неполный "успешный" backup)

**Severity:** ⚠️ WARNING

---

### E-7. Игнорирование `os.WriteFile` для master config

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/api/masking.go:186` (`patchRealityDestInConfig`)
- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:983-985` (`out, _ := json.MarshalIndent`; `os.WriteFile(..., 0644)` проигнорировано)

**Описание:** Провал записи config оставляет DB и файл рассинхронизированными без сигнала.

**Severity:** ⚠️ WARNING

---

### E-8. Игнорирование `json.Unmarshal` ошибок на сохранённых JSON-блобах

**Файлы:** `/home/hermes/projects/xkit-panel/internal/api/masking.go:67,124,197,214,277,288` и множество type assertions в `inbound_edit.go`

**Описание:** Чтение из nil map безопасно в Go (без panic), но malformed stored JSON тихо обрабатывается как пустой, и код переписывает config на основе этого.

**Severity:** ℹ️ INFO

---

### E-9. Игнорирование HTTP response decode ошибок

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/bot/bot.go:312` (`json.NewDecoder(resp.Body).Decode(&r)` в `SendFile`)
- `/home/hermes/projects/xkit-panel/internal/bot/bot.go:287,296` (`mw.WriteField`/`mw.Close` проигнорированы)

**Severity:** ℹ️ INFO

---

## 6. Проблемы конкурентности (Concurrency)

### CONC-1. *(см. C-1 выше — Critical data race в xray.Client.Reconnect)*

---

### CONC-2. Двойной `cmd.Wait()` на одном `exec.Cmd` в tgproxy Manager

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/tgproxy/manager.go:156-163` и `:188-198`

**Описание:** `Apply()` запускает goroutine-реппер `go func(){ cmd.Wait(); ... }()`. Когда `Apply`/`Stop` запускается снова, `stopLocked()` спавнит **вторую** goroutine, вызывающую `m.cmd.Wait()` на том же `*exec.Cmd`. Документация Go говорит вызывать `Wait` максимум один раз; конкурентные вызовы — race (один получит "wait: no child process"). Ошибки сбрасываются, но `m.running=false` bookkeeping ненадёжён.

**Severity:** ⚠️ WARNING

---

### CONC-3. Agent globals мутируют без синхронизации между HTTP-горутинами

**Файлы:**
- `/home/hermes/projects/xkit-panel/cmd/agent/main.go:117-119` (`lastCPU`, `haveCPU`)
- `/home/hermes/projects/xkit-panel/cmd/agent/main.go:195-196` (`lastNet`, `haveNet`)

**Описание:** `cpuPct()` (строка 121) и `netRate()` (строка 197) читают/пишут package-level state без lock. `http.Server` обслуживает каждый `/metrics`-запрос в своей goroutine, поэтому конкурентные запросы race на этих globals.

**Severity:** ⚠️ WARNING

---

### CONC-4. Long-held mutex при network I/O в antifilter `Refresh`

**Файл:** `/home/hermes/projects/xkit-panel/internal/antifilter/fetch.go:165-166`

**Описание:** `Refresh` держит `m.mu.Lock()` (deferred unlock) для всего тела, включая множественные `fetchETag` HTTP-вызовы с timeout 60s и fallback ladder. `RefreshNow` и 30-min ticker сериализуются на этом lock; один медленный refresh блокирует ручную кнопку "обновить сейчас" до минут.

**Severity:** ⚠️ WARNING

---

### CONC-5. `syncAllRules` держит `c.mu` при gRPC `ReplaceRules`/`AppendRules`

**Файл:** `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:533-534`

**Описание:** Mutex контроллера держится на всю перестройку правил, включая gRPC network calls и `Reconnect`+retry path. `refreshLoads`, `probeAllNodes`, `PushAssignment` все блокируются на `c.mu` в этом окне. Намеренная сериализация, но медленный/dead gRPC stallит health-probe loop.

**Severity:** ℹ️ INFO

---

## 7. Утечки ресурсов и misuse

### R-1. Unchecked type assertions (латентные panics)

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/bot/transport.go:228` — `dc := dialer.(proxy.ContextDialer)` без `ok` check. Panic, если SOCKS5 dialer не реализует `ContextDialer`.
- `/home/hermes/projects/xkit-panel/internal/api/awg_cascade.go:240` — `ln.Addr().(*net.TCPAddr).Port` unchecked.
- `/home/hermes/projects/xkit-panel/internal/backup/backup.go:210` — `out[i]["time"].(int64)` unchecked в sort comparator.

**Severity:** ⚠️ WARNING

---

### R-2. `time.Tick` для never-stopping goroutine

**Файл:** `/home/hermes/projects/xkit-panel/cmd/panel/main.go:193`

**Описание:** `for range time.Tick(time.Hour)` запускает goroutine для прунинга сессий без stop channel и игнорирует `Exec` error. `time.Tick` документирован как утечка (underlying ticker нельзя остановить). При выходе процесса это ОК, но graceful shutdown невозможен.

**Severity:** ℹ️ INFO

---

### R-3. Redundant double-close в backup `Create`

**Файл:** `/home/hermes/projects/xkit-panel/internal/backup/backup.go:144-146` vs defers at `:92,94,96`

**Описание:** `tw.Close(); gz.Close(); f.Close()` вызываются явно (для flush перед retention/TG-send) **и** снова через `defer`. Безвредно (Close идемпотентен), но указывает на спутанное flush-vs-defer намерение.

**Severity:** ℹ️ INFO

---

## 8. Неправильное использование библиотек

### M-1. Прямое `err == sql.ErrNoRows` вместо `errors.Is`

**Файлы:** `/home/hermes/projects/xkit-panel/internal/store/store.go:192,247` (паттерн переиспользуется в `auth.go` и др.)

**Описание:** Использует `==` вместо `errors.Is(err, sql.ErrNoRows)`. Работает сегодня с modernc.org/sqlite только если драйвер возвращает sentinel unwrapped; молча сломается, если драйвер начнёт оборачивать ошибку. Мёртвый `var _ = sql.ErrNoRows` в `hosts.go:44` показывает, что импорт был нужен и теперь vestigial.

**Severity:** ⚠️ WARNING

---

### M-2. `exec.Command("cat", path).Output()` для чтения файла вместо `os.ReadFile`

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/api/provision.go:465` (`addMasterOutbound`)
- `/home/hermes/projects/xkit-panel/internal/api/provision.go:610` (`removeMasterOutbound`)

**Описание:** Спавнит процесс `cat` для чтения `/usr/local/etc/xray/config.json` вместо `os.ReadFile` (который корректно используется в других местах, например `controller.go:736`). Несогласованно и расточительно.

**Severity:** ℹ️ INFO

---

### M-3. Webhook retry backoff — комментарий vs реализация

**Файл:** `/home/hermes/projects/xkit-panel/internal/notify/webhook.go:96-101`

**Описание:** Комментарий говорит "ретраи 3× с backoff (1s, 2s, 4s)", но `time.Duration(1<<attempt)` даёт 0s (attempt 0, нет sleep перед первой попыткой), 2s, 4s. Документированный 1s/2s/4s неточен.

**Severity:** ℹ️ INFO

---

## 9. Проблемы качества кода

### Q-1. Systematic dead-import keep-alive через `var _ = <pkg>.<symbol>` (14 вхождений)

Каждое подавляет ошибку "imported and not used", ссылаясь на иначе-неиспользуемый пакет через blank identifier. Остаток от рефакторинга — следует удалить импорт, а не заклеивать:

| Файл | Строка | Выражение |
|---|---|---|
| `/home/hermes/projects/xkit-panel/internal/balancer/node_billing.go` | 67 | `var _ = time.Now` |
| `/home/hermes/projects/xkit-panel/internal/balancer/notifications.go` | 90 | `var _ = time.Now` |
| `/home/hermes/projects/xkit-panel/internal/sidecar/sidecar.go` | 204 | `var _ = time.Now` |
| `/home/hermes/projects/xkit-panel/internal/subscription/formats.go` | 689 | `var _ = base64.StdEncoding` |
| `/home/hermes/projects/xkit-panel/internal/store/hosts.go` | 44 | `var _ = sql.ErrNoRows` |
| `/home/hermes/projects/xkit-panel/internal/tgproxy/socks.go` | 19 | `var _ = context.Background` |
| `/home/hermes/projects/xkit-panel/internal/antifilter/dat.go` | 170 | `var _ = bytes.Equal` |
| `/home/hermes/projects/xkit-panel/internal/api/amnezia_api.go` | 381 | `var _ = strings.TrimSpace` |
| `/home/hermes/projects/xkit-panel/internal/api/inbound_edit.go` | 214 | `var _ = strings.TrimSpace` |
| `/home/hermes/projects/xkit-panel/internal/api/hysteria2_smoke.go` | 219 | `var _ = store.Inbound{}` |
| `/home/hermes/projects/xkit-panel/internal/api/firewall.go` | 91 | `var _ = store.Inbound{}` |
| `/home/hermes/projects/xkit-panel/internal/api/routing_mode.go` | 150 | `var _ = store.AntifilterState{}` |
| `/home/hermes/projects/xkit-panel/cmd/agent/tunnel.go` | 150 | `var _ = exec.Command` |
| `/home/hermes/projects/xkit-panel/internal/api/amnezia_api.go` | 381 | (дублирует выше) |

**Severity:** ⚠️ WARNING

---

### Q-2. `MaxOpenConns(1)` + дублированные query-хелперы создают N+1/deadlock-prone паттерн

**Файл:** `/home/hermes/projects/xkit-panel/internal/store/store.go:31`

**Описание:** `db.SetMaxOpenConns(1)` означает, что любой nested открытый `rows` пока другой запрос активен — дедлок. Кодовая база несёт явные "УРОК"-комментарии с предупреждением (`controller.go:570-571`, `api.go:413`) и pre-load данных в память перед запросами. Однако **дублированные** загрузчики в `api`/`balancer` (`allNodes`, `allClients`) пере-реализуют тот же SQL вместо переиспользования `store`, так что каждый новый автор должен помнить ограничение. `dashboard` handler (`api.go:297`) вызывает `AssignmentsByNode` per-node в цикле (N+1); `nodes` handler делает то же с `NodeMTU`/`GetNodeBilling`.

**Severity:** ⚠️ WARNING

---

### Q-3. Hardcoded sleeps как синхронизация

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/api/provision.go:498,647` (2s после xray restart)
- `/home/hermes/projects/xkit-panel/internal/api/system_update.go:105` (3s)
- `/home/hermes/projects/xkit-panel/internal/api/system.go:203,206,223` (500ms/1s/3s)
- `/home/hermes/projects/xkit-panel/internal/tgproxy/manager.go:164` (1500ms "надеемся, что стартовало")

**Описание:** Угадывают readiness вместо polling.

**Severity:** ⚠️ WARNING

---

### Q-4. Hardcoded значения, которые стоит вынести в config

| Файл | Строка | Значение | Описание |
|---|---|---|---|
| `/home/hermes/projects/xkit-panel/internal/balancer/controller.go` | 341-342 | `cap = 50` | Magic number для fallback capacity |
| `/home/hermes/projects/xkit-panel/internal/amnezia/client.go` | 69 | `1.1.1.1` | DNS hardcoded в netstack |
| `/home/hermes/projects/xkit-panel/internal/api/awg_cascade.go` | 189-190 | `10.9.0.0/24`, `10.9.0.2` | Cascade subnet + master IP hardcoded |
| `/home/hermes/projects/xkit-panel/internal/api/api.go` | 64 | `240 * time.Second` | apiRequestTimeout (4 min) hardcoded |
| `/home/hermes/projects/xkit-panel/internal/balancer/controller.go` | 732 | `/usr/local/etc/xray/config.json` | masterConfigPath hardcoded |
| `/home/hermes/projects/xkit-panel/internal/api/system_update.go` | 27 | `xrayPinnedVersion = "26.11.9"` | Дублировано с `cmd/panel/main.go:271` |

**Severity:** ℹ️ INFO

---

### Q-5. Длинные/глубоко-вложенные функции

| Файл | Функция | Строки | Примечание |
|---|---|---|---|
| `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:529-729` | `syncAllRules` | ~200 | Держит mutex, глубокая вложенность |
| `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:880-987` | `applyRoutingRules` | ~107 | |
| `/home/hermes/projects/xkit-panel/internal/api/provision.go:176-460` | `provisionNode` | ~285 | |
| `/home/hermes/projects/xkit-panel/cmd/panel/main.go:364-577` | subscription handler | ~213 | Повторный `strings.SplitN` парсинг того же `subPath` |
| `/home/hermes/projects/xkit-panel/internal/api/manage.go:290-348` | `wizardProtocols` | | Dense one-liner compound statements |

**Severity:** ℹ️ INFO

---

### Q-6. Повторяющиеся manual SQL column lists вместо shared scan helper

**Описание:** 20-колоночный `SELECT ... FROM nodes` copy-pasted в:
- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:816,835`
- `/home/hermes/projects/xkit-panel/internal/api/api.go:333`
- `/home/hermes/projects/xkit-panel/internal/store/store.go:116,137`

с тем же списком аргументов `Scan`. Любое изменение схемы требует редактирования всех копий; mismatch тихо сломает (Scan error → пустой результат). Один `scanNode(rows)` helper устранил бы это.

**Severity:** ℹ️ INFO

---

### Q-7. `atoiSafe` — 2 копии с поведенческим расхождением (латентный bug)

**Файлы:**
- `/home/hermes/projects/xkit-panel/internal/bot/handlers.go:285` — возвращает `0` на *первом* non-digit (`"12a"` → `0`)
- `/home/hermes/projects/xkit-panel/internal/api/system.go:139` — `break` на non-digit (`"12a"` → `12`)

**Описание:** Та же цель, разная семантика — источник латентных багов.

**Severity:** ℹ️ INFO

---

### Q-8. Пустой пакет `internal/ui/`

**Файл:** `/home/hermes/projects/xkit-panel/internal/ui/` — директория без файлов.

**Описание:** Зарезервированный пакет, который никогда не был реализован. Следует удалить или задокументировать назначение.

**Severity:** ℹ️ INFO

---

## 10. Дубликаты функций — точные копии

### D-1. `clashRule` + `clashIPRule` — EXACT duplicate (2 копии каждый)

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/routing/routing.go:240` и `:250` | `/home/hermes/projects/xkit-panel/internal/subscription/antifilter_formats.go:15` и `:25` |

**Описание:** Строит Clash YAML rule string из `geosite:`/`domain:`/`geoip:` токена. Копия в subscription даже имеет комментарий "те же правила, что routing.ClashRules".

**Сходство:** byte-for-byte identical.

---

### D-2. `isCatchAllRule` — EXACT duplicate

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:779` | `/home/hermes/projects/xkit-panel/internal/api/node_survey.go:463` |

**Описание:** Детектирует Xray routing rule, которая является catch-all (port 0-65535 без user/inbound/domain/ip).

---

### D-3. `env` — EXACT duplicate

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/cmd/agent/main.go:55` | `/home/hermes/projects/xkit-panel/cmd/panel/main.go:596` |

**Описание:** Возвращает env var или default, если пусто.

---

### D-4. `writeJSON` — EXACT duplicate

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/cmd/agent/main.go:107` | `/home/hermes/projects/xkit-panel/internal/api/api.go:248` |

**Описание:** Устанавливает Content-Type JSON и кодирует значение в http.ResponseWriter.

---

### D-5. `ufwActive` — EXACT duplicate

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/amnezia/nat.go:81` | `/home/hermes/projects/xkit-panel/internal/firewall/firewall.go:31` |

**Описание:** Shell-out для проверки, установлен ли ufw и активен. Дополнительно: та же проверка **inline** в `OpenFirewallPort` (`nat.go:89`) вместо вызова функции.

---

### D-6. `humanBytes` — near-exact duplicate (4 копии)

| Копия | Файл | Особенность |
|---|---|---|
| 1 | `/home/hermes/projects/xkit-panel/internal/balancer/notifications.go:81` | Latin "B", compact |
| 2 | `/home/hermes/projects/xkit-panel/internal/bot/claim.go:116` (`humanBytesBot`) | Latin "B", compact — **byte-for-byte identical** к копии 1 |
| 3 | `/home/hermes/projects/xkit-panel/internal/subscription/page.go:357` | Latin "B", expanded |
| 4 | `/home/hermes/projects/xkit-panel/internal/bot/handlers.go:296` | Cyrillic "Б", expanded |

**Описание:** Форматирует байты как KB/MB/GB… по основанию 1024.

---

### D-7. `nowUnix` / `nowUnixAPI` — EXACT duplicate (3 копии)

| Копия | Файл |
|---|---|
| 1 | `/home/hermes/projects/xkit-panel/internal/bot/claim.go:125` (`nowUnix`) |
| 2 | `/home/hermes/projects/xkit-panel/internal/api/node_tags.go:11` (`nowUnix`) |
| 3 | `/home/hermes/projects/xkit-panel/internal/api/node_billing.go:9` (`nowUnixAPI` — просто переименована) |

**Описание:** `return time.Now().Unix()`.

---

## 11. Дубликаты функций — почти-идентичные

### D-8. SSH SOCKS-tunnel — ДВЕ почти-полные копии (крупнейшая находка)

| Копия 1 (bot) | Копия 2 (tgproxy) |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/bot/transport.go` | `/home/hermes/projects/xkit-panel/internal/tgproxy/tunnel.go` |

**Структуры:** `transport` (`newTransport`, `check`, `dialTunnel`, `killTunnel`, `socksOK`) vs `Tunnel` (`NewTunnel`, `check`, `dial`, `kill`, `socksProbe`).

**Описание:** Оба устанавливают `ssh -D <local-port> -N root@node` SOCKS5 туннель к прокси-ноде, выбирают кандидатную ноду, ждут поднятия порта, проверяют здоровье, и срывают при failure.

`dialTunnel` (transport.go:179) vs `dial` (tunnel.go:142): **near-byte-for-byte identical** — тот же `kill` → `os.Stat(sshKey)` → идентичная строка ошибки `"SSH-ключ нод не найден: %s"` → тот же `net.Listen("tcp","127.0.0.1:0")` free-port трюк → тот же `exec.Command("ssh", "-i", key, "-o","StrictHostKeyChecking=accept-new", ...)` → тот же 30-итерационный `net.DialTimeout` poll → та же ошибка `"SOCKS-порт не поднялся"` → тот же lock-protected state.

`check` (transport.go:109 vs tunnel.go:89): цикл выбора ноды byte-for-byte identical.

**Сходство:** ~90%. Bot-копия дополнительно строит http.Client/SOCKS transport и reaping goroutine; tgproxy-копия — tunnel-only. ~200 строк можно дедуплицировать.

---

### D-9. `randHex` / inline random-hex generation — 7+ копий

| Файл | Строка | Контекст |
|---|---|---|
| `/home/hermes/projects/xkit-panel/internal/bot/handlers.go` | 322 | `make`+`rand.Read`+`hex.EncodeToString` |
| `/home/hermes/projects/xkit-panel/cmd/panel/main.go` | 642 | `make`+`rand.Read`+`fmt.Sprintf("%x",...)` |
| `/home/hermes/projects/xkit-panel/internal/api/inbounds.go` | 22 | `hex.EncodeToString(randBytes(n))` |
| `/home/hermes/projects/xkit-panel/internal/api/manage.go` | 51 | `hex.EncodeToString(randBytes(8))` для subID |
| `/home/hermes/projects/xkit-panel/internal/api/node_agent.go` | 54-56 | token, N=24 |
| `/home/hermes/projects/xkit-panel/internal/bot/claim.go` | 18-20 | `GenerateClaimToken`, N=16 |
| `/home/hermes/projects/xkit-panel/internal/store/sub_prefix.go` | 14-16 | sub prefix, N=6 |
| `/home/hermes/projects/xkit-panel/internal/tgproxy/manager.go` | 49-53 | `GenFakeTLSSecret`, N=16 |

**Описание:** Генерация N случайных байт и hex-кодирование для IDs/tokens/secrets. `randBytes` уже существует в `api/manage.go:397`, но локальна для пакета.

---

### D-10. UUID v4 generation — 3 копии

| Копия | Файл |
|---|---|
| 1 | `/home/hermes/projects/xkit-panel/internal/bot/handlers.go:313` (`newUUID`) |
| 2 | `/home/hermes/projects/xkit-panel/internal/api/manage.go:390` (`newUUID`, использует `randBytes`) |
| 3 | `/home/hermes/projects/xkit-panel/cmd/panel/tunneluuid.go:56` (`randUUIDv4`, добавляет error fallback) |

**Описание:** RFC 4122 UUID v4 — `make([]byte,16)`+`rand.Read`, set `b[6]` version bits, `b[8]` variant bits. Копия в panel — наиболее робастная (проверяет `rand.Read` error).

---

### D-11. `procStat` / `procStatVals` — 3 копии

| Копия | Файл | Возвращает |
|---|---|---|
| 1 | `/home/hermes/projects/xkit-panel/cmd/agent/main.go:131` (`procStat`) | `idleTotal` struct |
| 2 | `/home/hermes/projects/xkit-panel/internal/api/sysstat.go:23` (`procStat`) | `(idle,total uint64)` |
| 3 | `/home/hermes/projects/xkit-panel/internal/balancer/metrics.go:80` (`procStatVals`) | `(idle,total uint64)` |

**Описание:** Читает `/proc/stat`, парсит первую `cpu` строку, суммирует поля, берёт `vals[3]` как idle.

---

### D-12. `netDevTotals` / `netDevTotalsVals` — 2 копии

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/api/netstats.go:26` (`netDevTotals`, возвращает `uint64`) | `/home/hermes/projects/xkit-panel/internal/balancer/metrics.go:92` (`netDevTotalsVals`, возвращает `int64`) |

**Описание:** Читает `/proc/net/dev`, суммирует rx/tx по не-loopback/veth/docker/br- интерфейсам.

---

### D-13. `netRate` — 2 копии

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/cmd/agent/main.go:197` (принимает `rx,tx int64` args) | `/home/hermes/projects/xkit-panel/internal/api/netstats.go:45` (без args, вызывает `netDevTotals()`) |

**Описание:** Вычисляет per-second rx/tx rate как delta от предыдущего сэмпла с guard против counter reset.

---

### D-14. `/proc/meminfo` parsing — 3 копии

| Копия 1 | Копия 2 | Копия 3 |
|---|---|---|
| `/home/hermes/projects/xkit-panel/cmd/agent/main.go:155` (`memInfo`) | `/home/hermes/projects/xkit-panel/internal/api/hardware.go:43` | `/home/hermes/projects/xkit-panel/internal/balancer/metrics.go:58` |

**Описание:** Читает `/proc/meminfo`, извлекает `MemTotal:` и `MemAvailable:`, вычисляет total/free/used.

---

### D-15. `atoiSafe` — 2 копии с поведенческим расхождением

*(см. Q-7 выше)*

---

### D-16. `validEmail` / `validClientEmail` — 2 копии

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/bot/handlers.go:272` (`validEmail`) | `/home/hermes/projects/xkit-panel/internal/api/manage.go:406` (`validClientEmail`) |

**Описание:** Проверяет email: 1–64 chars, содержит `@`, только `[a-zA-Z0-9._@+-]`.

---

### D-17. `subnetAddress` / `subnetAddr` — 2 копии

| Копия 1 | Копия 2 |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/amnezia/nat.go:164` (`subnetAddress`) | `/home/hermes/projects/xkit-panel/cmd/agent/tunnel.go:119` (`subnetAddr`) |

**Описание:** Превращает subnet `10.8.1.0/24` в server address `10.8.1.1/24` (сетит последний октет в `.1`).

---

### D-18. `strSetting` / `strFromMap` / `str` — 3 копии

| Копия 1 | Копия 2 | Копия 3 |
|---|---|---|
| `/home/hermes/projects/xkit-panel/internal/subscription/subscription.go:250` (`strSetting`) | `/home/hermes/projects/xkit-panel/internal/subscription/subscription.go:277` (`strFromMap`) — **тот же файл** | `/home/hermes/projects/xkit-panel/internal/api/rollback.go:286` (`str`) |

**Описание:** Type-assert `map[string]any` значение в `string`, иначе `""`. `strSetting` и `strFromMap` функционально идентичны и живут в одном пакете.

---

## 12. Повторяющиеся блоки кода

### D-19. SSH argument construction — повторяется в 4 местах

| Файл | Строка | Контекст |
|---|---|---|
| `/home/hermes/projects/xkit-panel/internal/api/node_agent.go` | 43 | `sshToNodeContext` |
| `/home/hermes/projects/xkit-panel/internal/api/tunnel_check.go` | 48 | inline `sshArgs` |
| `/home/hermes/projects/xkit-panel/internal/bot/transport.go` | 192 | внутри `dialTunnel` |
| `/home/hermes/projects/xkit-panel/internal/tgproxy/tunnel.go` | 154 | внутри `dial` |

**Описание:** Строит `-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/var/lib/xkit-panel/known_hosts -o LogLevel=ERROR -o ConnectTimeout=…` option list для `ssh`. `tunnel_check.go` строит свои args вместо переиспользования существующего `sshToNode`/`sshToNodeContext`.

---

### D-20. "Restart xray and wait for active" — 3 реализации + 7 bare calls

**Каноничная** (с wait + gRPC resync + inbound restore):
- `/home/hermes/projects/xkit-panel/internal/api/xray_restart.go:17` (`restartXrayAndSync`)

**Другие restart-with-wait:**
- `/home/hermes/projects/xkit-panel/cmd/agent/xray.go:106-117` (restart + 6s poll + rollback)
- `/home/hermes/projects/xkit-panel/internal/api/mtu.go:266` (shell `systemctl restart xray` + bash wait loop)

**Bare `exec.Command("systemctl","restart","xray").Run()` без wait/sync:**
| Файл | Строка |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/api/provision.go` | 495 |
| `/home/hermes/projects/xkit-panel/internal/api/provision.go` | 646 |
| `/home/hermes/projects/xkit-panel/internal/api/mtu.go` | 294 |
| `/home/hermes/projects/xkit-panel/internal/api/system.go` | 205 |
| `/home/hermes/projects/xkit-panel/internal/api/node_tags.go` | 56 |
| `/home/hermes/projects/xkit-panel/internal/api/node_tags.go` | 89 |

**Описание:** Bare calls обходят каноничный restart-and-sync (риск корректности: hot rules теряются при restart). `is-active xray` check также повторяется в: `api/doctor.go:51`, `api/xray_restart.go:27`, `cmd/agent/xray.go:61,110`, `cmd/agent/main.go:237`.

---

### D-21. HTTP client construction — повторяется в 6+ местах

| Файл | Строки |
|---|---|
| `/home/hermes/projects/xkit-panel/internal/bot/transport.go` | 45, 96, 118, 229 |
| `/home/hermes/projects/xkit-panel/internal/bot/bot.go` | 68 |
| `/home/hermes/projects/xkit-panel/internal/notify/webhook.go` | 43 |
| `/home/hermes/projects/xkit-panel/internal/antifilter/fetch.go` | 67 |

**Описание:** `&http.Client{Timeout: …}` с ad-hoc timeouts (8s, 10s, 40s, 60s). Bot-пакет один строит четыре 40s-клиента.

---

### D-22. System-stat collection — 3 параллельные реализации

| Реализация | Файлы |
|---|---|
| Agent | `cmd/agent/main.go`: `cpuPct`, `memInfo`, `diskInfo`, `uptime`, `loadAvg`, `procStat`, `netRate` |
| API | `internal/api/`: `sysStats`+`readCPUPct` (api.go:254), `hardware.go`, `netstats.go`, `sysstat.go` |
| Balancer | `internal/balancer/metrics.go`: `DefaultSampler`, `procStatVals`, `netDevTotalsVals`, meminfo parsing |

**Описание:** Три независимых `/proc`-based host-metric sampler'а. Базовые readers (procStat ×3, meminfo ×3, netdev ×2, netRate ×2) сами дублированы.

---

## 13. Рекомендации по консолидации

### Приоритеты консолидации

| Приоритет | Что | Копий | Выгода |
|---|---|---|---|
| **1** | SSH SOCKS tunnel (`bot/transport.go` ↔ `tgproxy/tunnel.go`) | 2 | ~200 строк дедуплицировано |
| **2** | `clashRule`/`clashIPRule`, `isCatchAllRule`, `env`, `writeJSON`, `ufwActive`, `nowUnix` | 2-4 каждый | Trivial shared util pkg |
| **3** | `randHex`/`randBytes` + `newUUID`/`randUUIDv4` | 10+ | Один crypto helper pkg |
| **4** | `humanBytes` (+`humanBytesBot`) | 4 | Один formatter |
| **5** | `/proc` readers: `procStat`×3, `netDevTotals`×2, meminfo×3, `netRate`×2 | 10 | Один hoststats pkg |
| **6** | `systemctl restart xray` bare calls (7) bypassing `restartXrayAndSync` | 7 | Корректность + dedup |
| **7** | SSH arg construction (4), HTTP client construction (6+) | 10 | Один SSH/HTTP helper |
| **8** | `validEmail`/`validClientEmail`, `subnetAddress`/`subnetAddr`, `strSetting`/`strFromMap`/`str`, `atoiSafe` | 2-3 каждый | Shared utils |

**Предлагаемая структура:** единый `internal/util` (crypto/ids, formatting, string extraction, host stats) плюс shared SSH helper устранили бы большую часть дубликатов.

---

## 14. Архитектурные наблюдения

### Паттерн: concrete structs + func-type hooks вместо интерфейсов

Кодовая база намеренно легка на Go interfaces — предпочитает concrete structs, wired в `main.go`. Поведенческие hooks — экспортированные func-typed fields, set caller'ом:

| Field | Где установлен | Назначение |
|---|---|---|
| `store.Store.EventHook` | `main.go` → `wh.Emit` | Store эмитит webhooks без import `notify` |
| `balancer.Controller.NotifyClient`/`NotifyAdmin` | `api`/`main.go` | Bot senders |
| `balancer.Controller.ProbeAWG` | `main.go` | AWG probe |
| `balancer.Controller.MetricSampler` | `api` via `StartMetrics` | Metrics |
| `bot.Bot.countryChange`/`rulesSync` | `main.go` | `ctrl.PushAssignment`/`SyncRulesNow` |
| `backup.Manager.tgSend` | `main.go` | TG send callback |
| `bot.transport.nodes` | `main.go` | `func() []tunnelNode` |
| `antifilter.Manager.Now` | для test substitution | `func() time.Time` |

### Не cross-package дубликаты (проверено)

Same-named файлы в разных пакетах (`ads_block.go`, `node_billing.go`, `metrics.go`, `hosts.go`, `passport.go`, `claim.go`, `happ.go`, `webhook.go`, `awg_cascade.go`, `client_routing.go`, `routing_mode.go`, `default_routing.go`, `autorenew.go`, `mtu.go`, `ip_limit.go`, `country*`) — это **намеренный layering pattern** (store=DB, api=HTTP handler, balancer=business logic), не copy-paste. Каждый файл — тонкий слой, вызывающий другие, а не пере-реализующий то же тело.

### Что в коде сделано хорошо

- **Atomic / rollback:** tunnel config applies to both ends atomically; `applyXrayConfig` (agent) validate→backup→write→restart→active-check→rollback; `SwapUserRule` adds new before removing old; `ReplaceRules` — atomic full-swap.
- **Idempotency:** migrations skip "duplicate column"; `EnsureAdmin`/`EnsureBase`/`OpenPort`/`SetupNAT` idempotent.
- **Security defaults:** argon2id (OWASP), constant-time compares, random login + one-time password, random secret path + sub-prefix + subId, decoy catch-all, login rate limiting, `MaxBytesReader` body limits, HttpOnly/Secure/SameSite cookies, no hardcoded secrets, UFW never touches SSH.
- **Testing:** extensive `*_test.go` и `*_ui_test.go` (browser-driven); `var` (not `const`) для URLs/paths для test substitution.

---

## Приложение: Индекс всех находок по severity

### 🔴 CRITICAL (1)
| ID | Файл | Кратко |
|---|---|---|
| C-1 | `internal/xray/client.go:69-88` | Data race в `Reconnect` — несинхронизированная подмена полей |

### ⚠️ WARNING (18)
| ID | Файл(ы) | Кратко |
|---|---|---|
| L-1 | `internal/api/api.go:266,308` | Мёртвый DB-запрос в dashboard |
| L-2 | `internal/amnezia/client.go:46-49` | MTU в `NewClient` вычисляется и выбрасывается |
| L-4 | `cmd/agent/main.go:69-75` | Auth обходится без токена |
| E-1 | `internal/auth/auth.go:142` + 3 др. | Игнор `crypto/rand` errors |
| E-2 | `internal/balancer/controller.go:825,854` + 3 др. | Игнор `rows.Scan` errors |
| E-3 | `internal/balancer/controller.go:373` | `enforce` quota loop: пустой email при scan error |
| E-4 | `internal/balancer/controller.go:412,424,511` + 7 др. | Игнор DB `Exec` errors |
| E-5 | `internal/api/provision.go:237` | Игнор `ssh-keygen` failure |
| E-6 | `internal/backup/backup.go:84,115,124,131,136` | Backup игнорит WAL-checkpoint + addFile errors |
| E-7 | `internal/api/masking.go:186` + `controller.go:983` | Игнор `os.WriteFile` для master config |
| CONC-2 | `internal/tgproxy/manager.go:156-163,188-198` | Двойной `cmd.Wait()` race |
| CONC-3 | `cmd/agent/main.go:117-119,195-196` | Agent globals без синхронизации |
| CONC-4 | `internal/antifilter/fetch.go:165-166` | Long-held mutex при network I/O |
| R-1 | `internal/bot/transport.go:228` + 2 др. | Unchecked type assertions |
| M-1 | `internal/store/store.go:192,247` | `==` вместо `errors.Is` |
| Q-1 | 14 файлов | Dead-import keep-alive `var _ =` |
| Q-2 | `internal/store/store.go:31` | `MaxOpenConns(1)` + дублированные loaders |
| Q-3 | 5 файлов | Hardcoded sleeps как синхронизация |

### ℹ️ INFO (14)
| ID | Файл(ы) | Кратко |
|---|---|---|
| L-5 | `internal/balancer/controller.go:188-199` | `probeNodeUDP` over-broad "alive" |
| L-6 | `internal/api/manage.go:33-34` | Путаное сообщение об ошибке |
| E-8 | `internal/api/masking.go` (6 строк) + `inbound_edit.go` | Игнор `json.Unmarshal` errors |
| E-9 | `internal/bot/bot.go:287,296,312` | Игнор HTTP decode/multipart errors |
| CONC-5 | `internal/balancer/controller.go:533-534` | `syncAllRules` holds mutex при gRPC |
| R-2 | `cmd/panel/main.go:193` | `time.Tick` leak |
| R-3 | `internal/backup/backup.go:144-146` | Redundant double-close |
| M-2 | `internal/api/provision.go:465,610` | `cat` вместо `os.ReadFile` |
| M-3 | `internal/notify/webhook.go:96-101` | Backoff comment mismatch |
| Q-4 | 6 файлов | Hardcoded config values |
| Q-5 | 5 функций | Длинные/глубоко-вложенные функции |
| Q-6 | 4 файла | Повторяющиеся SQL column lists |
| Q-7 | `bot/handlers.go:285` + `api/system.go:139` | `atoiSafe` поведенческое расхождение |
| Q-8 | `internal/ui/` | Пустой пакет |

---

*Отчёт сгенерирован на основе анализа ~115 production Go-файлов тремя параллельными агентами: структура проекта, поиск дубликатов, поиск ошибок и качества кода. Каждая находка проверена чтением actual code, а не pattern-matching.*
