# XKIT Panel — Архитектурный аудит: дизайн, предложения, улучшения

**Дата:** 2026-12-03
**Проект:** `github.com/kambarro/xkit-panel` (Go 1.27.3)
**Базируется на:** `reports/2026-12-03-full-code-audit.md` (код-аудит) + `reports/2026-12-03-audit-fixes.md` (исправления)

---

## Оглавление

1. [God object: `balancer.Controller`](#1-god-object-balancercontroller)
2. [`MaxOpenConns(1)` + дублированный SQL — архитектурный запах](#2-maxopenconns1--дублированный-sql--архитектурный-запах)
3. [`config.json` как второй источник правды](#3-configjson-как-второй-источник-правды)
4. [API пакет — ~60 файлов, ~120 маршрутов в одном пакете](#4-api-пакет--60-файлов-120-маршрутов-в-одном-пакете)
5. [Отсутствие structured logging](#5-отсутствие-structured-logging)
6. [Отсутствие network-layer абстракции (5 способов работы с SSH)](#6-отсутствие-network-layer-абстракции-5-способов-работы-с-ssh)
7. [Что сделано хорошо — не трогать](#7-что-сделано-хорошо--не-трогать)
8. [Приоритеты внедрения](#8-приоритеты-внедрения)

---

## 1. God object: `balancer.Controller`

### Проблема

`internal/balancer/controller.go` — один объект, один мьютекс, 10+ ответственностей:

| Ответственность | Где в коде | Файл |
|---|---|---|
| Health-пробы (TCP+TLS+UDP) | `probeAllNodes`, `probeNode`, `probeNodeUDP` | `internal/balancer/controller.go:170-230` |
| Sticky-назначения | `reevaluate`, `PickNode`, `Assign`, `fallbackCountry` | `internal/balancer/balancer.go` |
| Enforcement: expiry checking | `enforce` → `ExpiredClients` → `disableClient` | `internal/balancer/controller.go:355-390` |
| Enforcement: quota | `enforce` → `rows.Scan` → `disableClient` | `internal/balancer/controller.go:370-381` |
| Enforcement: IP-limit | `enforceIPLimits` | `internal/balancer/ip_limit.go` |
| Enforcement: autorenewal | `processRenewals` | `internal/balancer/controller.go:400-428` |
| Enforcement: notifications | `processNotifications` | `internal/balancer/notifications.go` |
| Enforcement: node billing | `collectNodeTraffic` | `internal/balancer/node_billing.go` |
| Enforcement: node expiry reminders | `node_expiry_notify.go` | `internal/balancer/node_expiry_notify.go` |
| Rule rebuild + gRPC push | `syncAllRules` (~200 строк, держит мьютекс) | `internal/balancer/controller.go:541-729` |
| Persist в config.json | `applyRoutingRules` (~107 строк) | `internal/balancer/controller.go:901-1015` |
| Metrics sampling | `MetricSampler`, `DefaultSampler` | `internal/balancer/metrics.go` |
| Ads-block rules | `applyAdsBlockRules` | `internal/balancer/ads_block.go` |
| Strip legacy migration | `StripLegacyCountryRules` | `internal/balancer/strip_legacy.go` |

### Почему это важно

- **`syncAllRules`** (`controller.go:541-729`) держит `c.mu` → блокирует пробы → медленный gRPC stallит health-checks. Даже после CONC-5 fix (мьютекс отпускается перед gRPC), сборка правил всё ещё под локом.
- Любой баг в enforcement рискует положить пробы или назначения — всё в одном цикле `enforce`.
- `syncAllRules` — ~200 строк глубокой вложенности, трудно верифицировать корректность.
- `applyRoutingRules` — ~107 строк, персистит routing в config.json под тем же мьютексом.
- Тестировать каждый механизм изолированно сложно — всё завязано на `Controller`.

### Предложение

Разделить `Controller` на 3 компонента:

```
internal/balancer/
├── controller.go    — Probe + Pick + Assign + SyncRules (только routing)
├── enforcer.go      — Expiry/Quota/IP-limit/Autorenew (свой тикер, свой мьютекс)
├── notifier.go      — Client/Admin notifications (уже частично в notifications.go)
├── billing.go       — Node traffic collection (уже в node_billing.go)
└── metrics.go       — MetricSampler (уже отдельный)
```

- **`Enforcer`** имеет свой `loop(ctx, 60s)` и свой `mu`. Читает state через `Controller.Assignments()` (RLock).
- **`Controller`** остаётся: probe → pick → assign → syncRules. Мьютекс только на rule rebuild.
- **`Notifier`** — отдельный компонент, вызывается из `Enforcer` через func-type hook (как сейчас `NotifyClient`/`NotifyAdmin`).

### Файлы для изменения

- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go` — вынести `enforce`, `processRenewals`, `processNotifications`, `enforceIPLimits` в `enforcer.go`
- `/home/hermes/projects/xkit-panel/internal/balancer/notifications.go` — вынести в `notifier.go` (или оставить, но вызывать из `Enforcer`)
- `/home/hermes/projects/xkit-panel/internal/balancer/ip_limit.go` — вызывать из `Enforcer`
- `/home/hermes/projects/xkit-panel/internal/balancer/node_billing.go` — вызывать из `Enforcer`
- `/home/hermes/projects/xkit-panel/internal/balancer/node_expiry_notify.go` — вызывать из `Enforcer`
- `/home/hermes/projects/xkit-panel/cmd/panel/main.go` — wire `Enforcer` отдельно от `Controller`

---

## 2. `MaxOpenConns(1)` + дублированный SQL — архитектурный запах

### Проблема

`internal/store/store.go:31` — `db.SetMaxOpenConns(1)`. Это правильно для SQLite (single writer), но ограничение **не enforced архитектурно**, а только комментариями «УРОК»:

| Где | Что | Проблема |
|---|---|---|
| `internal/store/store.go` | Правильные методы с `rows.Err()` проверкой | Эталон |
| `internal/balancer/controller.go:840-855` | Свой `allNodes` / `allClients` (дубликат SQL) | N+1/deadlock риск, игнор Scan errors (E-2, теперь fixed, но корневая причина осталась) |
| `internal/api/api.go:333-350` | Свой `allNodes` (дубликат SQL) | То же |
| `internal/api/api.go:435-450` | Свой `clients` handler (дубликат SQL) | То же |
| `internal/api/manage.go:330-348` | Свой `wizardProtocols` (дубликат SQL) | То же |

20-колоночный `SELECT ... FROM nodes` copy-pasted в **4 местах** с одинаковым `Scan` аргумент-листом:
- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:835`
- `/home/hermes/projects/xkit-panel/internal/api/api.go:333`
- `/home/hermes/projects/xkit-panel/internal/store/store.go:116` и `:137`

Любое изменение схемы требует редактирования всех копий; mismatch тихо сломает (Scan error → пустой результат).

Дополнительно — N+1 паттерны:
- `dashboard` handler (`api.go:297`) вызывает `AssignmentsByNode` per-node в цикле
- `nodes` handler делает то же с `NodeMTU`/`GetNodeBilling` per node

### Предложение

**Все DB-запросы — только через `store` методы.**

1. Удалить `allNodes`/`allClients` из `controller.go` и `api.go` — использовать `store.AllNodes()` / `store.AllClients()`.
2. Если `store` не хватает метода — добавить его в `store`.
3. Создать единый `scanNode(rows *sql.Rows) (Node, error)` helper в `store.go` — устраняет копирование SQL column list.
4. Для N+1: добавить batch-методы в store (`AssignmentsByAllNodes() map[string][]Assignment`, `NodeMTUs() map[string]int`).

### Файлы для изменения

- `/home/hermes/projects/xkit-panel/internal/store/store.go` — добавить `scanNode()`, `AllNodes()`, `AllClients()`, batch-методы
- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go:840-855` — удалить дубликаты, использовать store
- `/home/hermes/projects/xkit-panel/internal/api/api.go:333,435` — удалить дубликаты, использовать store
- `/home/hermes/projects/xkit-panel/internal/api/manage.go:330-348` — использовать store

---

## 3. `config.json` как второй источник правды

### Проблема

Routing rules живут **в двух местах**:

| Источник | Где | Что хранит |
|---|---|---|
| SQLite | `assignments`, `routing_mode`, `default_routing`, `client_routing` | State: кто на какой ноде, режим, правила |
| `/usr/local/etc/xray/config.json` | `masterConfigPath` (`controller.go:732`) | Persisted rules — чтобы survive после restart xray |

Если запись в config.json падает (E-7, теперь логируется, но не исправляется), DB и файл **расходятся** без механизма reconciliation.

- `/home/hermes/projects/xkit-panel/internal/api/xray_watch.go` — детектит внешний `systemctl restart xray` и зовёт `SyncRules`
- Но **не детектит рассинхронизацию правил** — если config.json был битый/старый, `SyncRules` читает его и rebuilds на основе potentially-stale данных

Цепочка рассинхронизации:
1. `applyRoutingRules` пишет в config.json → падает → логируется (E-7 fix)
2. DB уже обновлена (assignment сменён)
3. xray рестартует (внешний или watchdog)
4. `xray_watch.go` зовёт `SyncRules` → `syncAllRules` читает DB (правильно), пишет rules в gRPC (правильно), персистит в config.json (правильно)
5. **НО**: между шагами 1 и 4 — config.json и DB рассинхронизированы, и любой restart в этом окне поднимёт stale rules

### Предложение

Добавить `reconcileConfig()` — на старте панели и после каждого `syncAllRules`:

```go
func (c *Controller) reconcileConfig() error {
    // 1. Прочитать config.json routing rules
    // 2. Сравнить с тем, что должно быть по DB (assignments + routing_mode + default_routing)
    // 3. Если расходятся → переписать config.json
    // 4. Залогировать расхождение в events
}
```

Вызвать:
- На старте панели (`cmd/panel/main.go` после `RestoreInbounds`)
- После каждого `syncAllRules` (в конце метода)

`ListRules` уже есть в gRPC клиенте (`internal/xray/client.go`) — можно сравнивать не с файлом, а с **live xray rules** (ещё надёжнее).

### Файлы для изменения

- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go` — добавить `reconcileConfig()`, вызвать в конце `syncAllRules`
- `/home/hermes/projects/xkit-panel/cmd/panel/main.go` — вызвать на старте после inbound restore
- `/home/hermes/projects/xkit-panel/internal/xray/client.go` — `ListRules` уже есть, использовать

---

## 4. API пакет — ~60 файлов, ~120 маршрутов в одном пакете

### Проблема

`internal/api/` — монолит:

| Метрика | Значение |
|---|---|
| Файлов | ~60 |
| Маршрутов | ~120 (в одном `Router()`) |
| Пакет | один `api` |
| Размер `api.go` | `Router()` + `Server` struct + `writeJSON` + dashboard/sysstats/health |

Проблемы:
- Любой import cycle мгновенно блокирует → поэтому столько func-type hooks (NotifyClient, ProbeAWG, MetricSampler, и т.д.)
- Изменения в node management требуют пересборку всего api
- `Router()` в `api.go` — ~120 маршрутов в одной функции, трудно навигировать
- Нет границ между доменами (clients/nodes/system/public)

### Предложение

Разбить по доменам (к 1.4.0):

```
internal/api/
├── api.go              — Server struct, writeJSON, Router() (композиция)
├── dashboard/
│   └── dashboard.go    — dashboard, sysstats, health, hardware, netstats
├── clients/
│   ├── manage.go       — createClient, deleteClient, wizardProtocols
│   ├── protocols.go    — client_protocols, hwid
│   └── routing.go      — client_routing, default_routing
├── nodes/
│   ├── provision.go    — provisionNode, provision_status
│   ├── manage.go       — node_manage, node_settings, node_tags
│   ├── transport.go    — node_transport, retunnel, tunnel_edit
│   └── survey.go       — node_survey, tunnel_check
├── system/
│   ├── firewall.go     — firewall, fail2ban
│   ├── backup.go       — backup_api
│   ├── update.go       — system_update, system_bbr
│   └── restart.go      — xray_restart, xray_watch
└── public/
    ├── subscription.go — subscription handler, links
    ├── routing.go      — public_routing, public_country
    └── antifilter.go   — antifilter_sub
```

Каждый под-пакет:
```go
func Register(r chi.Router, s *Server) {
    r.Route("/api/clients", func(r chi.Router) {
        r.Get("/", s.listClients)
        r.Post("/", s.createClient)
        // ...
    })
}
```

`Server` struct остаётся в `api.go`, но методы расходятся по под-пакетам. Import cycles решаются через: под-пакеты зависят от `api.Server` (reverse dependency через interface или shared struct).

### Файлы для изменения

Это крупный рефакторинг — описать паттерн на представительных файлах:

- `/home/hermes/projects/xkit-panel/internal/api/api.go` — `Server` struct + `Router()` вызывает `subpkg.Register(r, s)`
- `/home/hermes/projects/xkit-panel/internal/api/manage.go` → `internal/api/clients/manage.go`
- `/home/hermes/projects/xkit-panel/internal/api/provision.go` → `internal/api/nodes/provision.go`
- `/home/hermes/projects/xkit-panel/internal/api/firewall.go` → `internal/api/system/firewall.go`
- `/home/hermes/projects/xkit-panel/internal/api/subscription_links.go` → `internal/api/public/subscription.go`
- (остальные ~55 файлов — аналогично по домену)

---

## 5. Отсутствие structured logging

### Проблема

Везде `log.Printf` — стандартная библиотека, без levels, без structured fields:

| Пример | Где | Проблема |
|---|---|---|
| `log.Printf("enforce: %s отключён (%s)", email, reason)` | `controller.go:527` | Нет level, нет structured field, не отфильтровать по email |
| `log.Printf("autorenew %s: %v", d.Email, err)` | `controller.go:411` | Ошибка смешана с контекстом в строку |
| `log.Printf("disableClient %s: %v", email, err)` | `controller.go:522` | То же |
| `log.Printf("disableNode %s: %v", n.ID, err)` | `controller.go:433` | То же |
| `log.Printf("applyRoutingRules write %s: %v", cfgPath, werr)` | `controller.go:1013` | То же |

Проблемы:
- Нет log levels (debug/info/warn/error) — всё валится в один поток
- Нет structured fields (node_id, client_email, duration, source) — нельзя фильтровать
- Невозможно grep'ать логи по клиенту/ноде без угадывания формата
- Webhook events (`store.AddEvent`) и log messages — две разные системы с пересекающимся контекстом
- При production-инциденте: чтобы найти почему клиент X ушёл direct, нужно grep по email + угадывать таймстемп

### Предложение

`slog` (stdlib, Go 1.21+) — минимальный порог входа, не нужно тащить zap/zerolog:

```go
// Было:
log.Printf("enforce: %s отключён (%s)", email, reason)

// Стало:
slog.Info("client disabled", "email", email, "reason", reason, "source", "enforce")
```

```go
// Было:
log.Printf("disableClient %s: %v", email, err)

// Стало:
slog.Error("disableClient failed", "email", email, "err", err, "source", "enforce")
```

Дополнительно:
- Уровни: `slog.Debug` (пробы/детали), `slog.Info` (нормальные операции), `slog.Warn` (проблемы с fallback), `slog.Error` (сбои)
- Structured fields: `email`, `node_id`, `inbound_tag`, `duration_ms`, `source`
- Опционально: JSON handler для production, text handler для dev (через флаг/env)

### Файлы для изменения (представительные — паттерн повторяется везде)

- `/home/hermes/projects/xkit-panel/internal/balancer/controller.go` — ~15 вызовов `log.Printf`
- `/home/hermes/projects/xkit-panel/internal/api/provision.go` — ~10 вызовов
- `/home/hermes/projects/xkit-panel/internal/api/system.go` — ~5 вызовов
- `/home/hermes/projects/xkit-panel/internal/api/system_update.go` — ~5 вызовов
- `/home/hermes/projects/xkit-panel/internal/antifilter/fetch.go` — ~5 вызовов
- `/home/hermes/projects/xkit-panel/internal/tgproxy/manager.go` — ~3 вызова
- `/home/hermes/projects/xkit-panel/cmd/panel/main.go` — ~10 вызовов
- `/home/hermes/projects/xkit-panel/cmd/agent/main.go` — ~3 вызова
- (всего ~80-100 вызовов `log.Printf` по проекту)

---

## 6. Отсутствие network-layer абстракции (5 способов работы с SSH)

### Проблема

Сейчас в проекте **5 разных способов** работать с SSH/нодами:

| Способ | Где | Что делает |
|---|---|---|
| **Bot SSH SOCKS-туннель** | `internal/bot/transport.go` (`newTransport`, `dialTunnel`, `check`, `killTunnel`) | `ssh -D <port> -N root@node`, SOCKS5 dialer, HTTP client, reaping goroutine |
| **TGProxy SSH SOCKS-туннель** | `internal/tgproxy/tunnel.go` (`NewTunnel`, `dial`, `check`, `kill`, `socksProbe`) | `ssh -D <port> -N root@node`, SOCKS5 probe, tunnel-only |
| **Node agent SSH-команды** | `internal/api/node_agent.go:43` (`sshToNodeContext`) | `ssh -i key -o StrictHostKeyChecking=accept-new ... root@host <cmd>` |
| **Provision SSH-команды** | `internal/api/provision.go` (inline heredoc'и, `sshCmd`) | SSH-команды для установки/настройки ноды |
| **Tunnel check SSH-аргументы** | `internal/api/tunnel_check.go:48` (inline `sshArgs`) | Свои SSH-аргументы вместо переиспользования хелпера |

Дублировано:
- SSH option construction (`-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=...`) — **4 места** (D-19)
- HTTP client construction (`&http.Client{Timeout: …}`) — **6+ мест** (D-21)
- SSH SOCKS tunnel logic — **2 копии ~200 строк, ~90% идентичны** (D-8)

Это не просто дубликат кода — это симптом отсутствия **network-layer абстракции**. Каждый новый способ работы с нодой = новый copy-paste.

### Предложение

Создать `internal/nodecomm`:

```go
package nodecomm

// NodeSSH — SSH-подключение к ноде (ключ + known_hosts + options).
type NodeSSH struct {
    Host     string
    Port     int
    KeyPath  string
    SSHPort  int
}

// Run — выполнить команду на ноде, вернуть stdout.
func (n *NodeSSH) Run(ctx context.Context, cmd string) (string, error)

// RunScript — выполнить multiline-скрипт (heredoc).
func (n *NodeSSH) RunScript(ctx context.Context, script string) (string, error)

// Tunnel — поднять SSH SOCKS5 туннель (-D), вернуть локальный listener.
func (n *NodeSSH) Tunnel(ctx context.Context) (net.Listener, error)

// Dialer — вернуть SOCKS5 dialer через туннель.
func (n *NodeSSH) Dialer(ctx context.Context) (proxy.Dialer, error)

// HTTPClient — вернуть HTTP client через SOCKS5 туннель.
func (n *NodeSSH) HTTPClient(ctx context.Context, timeout time.Duration) (*http.Client, error)

// Close — закрыть туннель/сессию.
func (n *NodeSSH) Close() error
```

Bot и tgproxy используют его:
```go
// bot/transport.go
func newTransport(nodes func() []tunnelNode, key string) *transport {
    return &transport{nodeSSH: &nodecomm.NodeSSH{KeyPath: key}}
}

// tgproxy/tunnel.go
func NewTunnel(nodes func() []nodecomm.NodeSSH, key string) *Tunnel {
    return &Tunnel{key: key}
}
```

Это закрывает **D-8, D-19, D-21** одновременно.

### Файлы для создания/изменения

- `/home/hermes/projects/xkit-panel/internal/nodecomm/nodecomm.go` — **новый** пакет
- `/home/hermes/projects/xkit-panel/internal/bot/transport.go` — использовать `nodecomm`, удалить `dialTunnel`/`check`/`killTunnel` (~200 строк → ~20)
- `/home/hermes/projects/xkit-panel/internal/tgproxy/tunnel.go` — использовать `nodecomm`, удалить `dial`/`check`/`kill` (~180 строк → ~20)
- `/home/hermes/projects/xkit-panel/internal/api/node_agent.go:43` — использовать `nodecomm.NodeSSH`
- `/home/hermes/projects/xkit-panel/internal/api/tunnel_check.go:48` — использовать `nodecomm.NodeSSH`
- `/home/hermes/projects/xkit-panel/internal/api/provision.go` — использовать `nodecomm.NodeSSH.RunScript` для heredoc'ов

---

## 7. Что сделано хорошо — не трогать

### Func-type hooks вместо интерфейсов

Паттерн: constructor takes `*store.Store` + `*xray.Client`; behavior hooks — exported func-typed fields set by caller.

| Field | Где установлен | Назначение |
|---|---|---|
| `store.Store.EventHook` | `cmd/panel/main.go` → `wh.Emit` | Store эмитит webhooks без import `notify` |
| `balancer.Controller.NotifyClient`/`NotifyAdmin` | `api`/`main.go` | Bot senders |
| `balancer.Controller.ProbeAWG` | `main.go` | AWG probe |
| `balancer.Controller.MetricSampler` | `api` via `StartMetrics` | Metrics |
| `bot.Bot.countryChange`/`rulesSync` | `main.go` | `ctrl.PushAssignment`/`SyncRulesNow` |
| `backup.Manager.tgSend` | `main.go` | TG send callback |
| `bot.transport.nodes` | `main.go` | `func() []tunnelNode` |
| `antifilter.Manager.Now` | для test substitution | `func() time.Time` |

**Для этого проекта это правильно.** Малая команда, понятные границы, нет over-engineering. Не нужно вводить интерфейсы ради интерфейсов.

### Atomic / rollback паттерны

- `SwapUserRule` — add new before removing old (no micro-gap)
- `ReplaceRules` — atomic full-swap for failover without breaking sessions
- `applyXrayConfig` (agent) — validate→backup→write→restart→active-check→rollback
- Antifilter A/B dat-file swap — deterministic hot-reload

Зрелый дизайн, не трогать.

### Camouflage by default

- Decoy catch-all для scanners
- Random secret path + random sub-prefix + random subId
- Anti-probing (`validSubID`, `decoyResponse`, `decoyHTML`)
- Login rate limiting with exponential backoff
- HttpOnly/Secure/SameSite cookies

Security-дизайн на уровне, не трогать.

### Idempotency

- Migrations skip "duplicate column"
- `EnsureAdmin`/`EnsureBase`/`OpenPort`/`SetupNAT` — idempotent
- `AddUserRule` — remove-then-add on same ruleTag

Правильно, не трогать.

### Тесты с browser-driven UI

`*_ui_test.go` через реальный браузер — сильнее чем unit-тесты для UI. `var` (not `const`) для URLs/paths позволяет test substitution.

---

## 8. Приоритеты внедрения

| # | Что | Когда | Усилие | Выгода | Закрывает аудит-находки |
|---|---|---|---|---|---|
| 1 | **Store как единая DB-точка** (п.2) | 1.2.4 | 🟢 малое | Убирает класс багов навсегда (deadlock, Scan errors, N+1) | Q-2, Q-6, E-2 (корневая причина) |
| 2 | **Reconcile config.json** (п.3) | 1.2.4 | 🟡 среднее | Закрывает рассинхронизацию DB↔config.json | E-7 (корневая причина) |
| 3 | **`slog` вместо `log.Printf`** (п.5) | 1.3.0 | 🟡 среднее | Observable production, фильтрация по клиенту/ноде | — |
| 4 | **`internal/nodecomm`** (п.6) | 1.3.0 | 🟡 среднее | Убирает ~5 дубликатов, единый SSH-layer | D-8, D-19, D-21 |
| 5 | **Разбить `balancer.Controller`** (п.1) | 1.3.0 | 🔴 большое | Тестируемость, изоляция, убирает мьютекс-stall | CONC-5 (корневая причина) |
| 6 | **Разбить `internal/api`** (п.4) | 1.4.0 | 🔴 большое | Сборка, import cycles, навигация | — |
| 7 | **Консолидация дубликатов** (D-1..D-7) | 1.3.0 | 🟡 среднее | `internal/util` (crypto/ids, formatting, string extraction, host stats) | D-1..D-7, D-9..D-18, D-22 |

### Предлагаемая структура после рефакторинга

```
internal/
├── nodecomm/          — НОВЫЙ: SSH, SOCKS-туннели, HTTP client factory (п.6)
├── util/              — НОВЫЙ: randHex/randBytes, newUUID, humanBytes, strSetting, atoiSafe (п.7)
├── hoststats/         — НОВЫЙ: procStat, netDevTotals, memInfo, netRate (п.7, D-11..D-14, D-22)
├── store/             — ЕДИНАЯ точка DB, scanNode helper, batch-методы (п.2)
├── balancer/
│   ├── controller.go  — Probe + Pick + Assign + SyncRules (п.1)
│   ├── enforcer.go    — НОВЫЙ: Expiry/Quota/IP-limit/Autorenew (п.1)
│   └── ...
├── api/
│   ├── api.go         — Server struct, Router() композиция (п.4)
│   ├── dashboard/     — НОВЫЙ под-пакет (п.4)
│   ├── clients/       — НОВЫЙ под-пакет (п.4)
│   ├── nodes/         — НОВЫЙ под-пакет (п.4)
│   ├── system/        — НОВЫЙ под-пакет (п.4)
│   └── public/        — НОВЫЙ под-пакет (п.4)
└── ... (остальные пакеты без изменений)
```

---

*Документ основан на полном аудите ~115 Go-файлов проекта xkit-panel. Каждое предложение включает конкретные пути к файлам и строкам для исполнения.*
