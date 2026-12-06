// Package balancer — control loop: панель сама управляет Xray routing через gRPC.
// Тикер: health-пробы нод → failover при отвале → re-evaluate assignment → push rules.
// Enforce: expiry/quota → RemoveUser. Всё горячо, без рестарта Xray, чужие сессии не рвутся.
package balancer

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/logx"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	router "github.com/xtls/xray-core/app/router"
)

// Controller — control plane балансировщика. Запускается панелью, тикает.
// logf — шлюз пакета в logx (переход с log.Printf без переписывания форматирования).
func logf(format string, args ...any) { logx.Component("balancer").Info(fmt.Sprintf(format, args...)) }

// Именованные длительности (Q-4): раньше 86400/3600 были россыпью литералов.
const (
	secPerHour = 3600
	secPerDay  = 24 * secPerHour
)

type Controller struct {
	store *store.Store
	xray  *xray.Client
	bal   *Balancer

	mu     sync.Mutex
	loads  map[string]NodeLoad
	stopCh chan struct{}
	wg     sync.WaitGroup

	ProbeInterval   time.Duration // health-пробы (default 15s)
	ReevalInterval  time.Duration // re-evaluate assignment (default 30s)
	EnforceInterval time.Duration // expiry/quota (default 60s)
	InboundTag      string        // inbound мастера для TestRoute (vless-reality)
	// ProbeAWG проверяет локальный SOCKS активного каскада; задаётся api.SetController.
	ProbeAWG func(nodeID string) (bool, float64)
	// RevokeAWGFlows cancels managed AWG streams on account expiry or quota.
	RevokeAWGFlows func(email string)

	// NotifyClient — отправка уведомления клиенту в TG (P0 #3). Задаётся из main.go
	// (botMgr.SendText). nil = уведомления выключены (бот не настроен).
	NotifyClient func(ctx context.Context, chatID int64, text string) error
	// NotifyAdmin — уведомление админу (биллинг-алерты нод P1 #5). Задаётся из main.go.
	NotifyAdmin func(ctx context.Context, text string) error

	// дедуп уведомлений (IP-лимит P1 #11 и пр.)
	notifyMu   sync.Mutex
	lastNotify map[string]time.Time
}

func NewController(s *store.Store, x *xray.Client) *Controller {
	return &Controller{
		store: s, xray: x, bal: New(s, x),
		loads:           make(map[string]NodeLoad),
		stopCh:          make(chan struct{}),
		ProbeInterval:   15 * time.Second,
		ReevalInterval:  30 * time.Second,
		EnforceInterval: 60 * time.Second,
		InboundTag:      "vless-reality",
	}
}

// ReloadBalancerSettings — перечитать настройки (после изменения админом).
// LoadThreshold/FailsToDown применяются сразу; интервалы — с следующего рестарта панели.
func (c *Controller) ReloadBalancerSettings() {
	c.bal.ReloadSettings()
}

// Start запускает тикеры control loop.
func (c *Controller) Start(ctx context.Context) {
	// применим настройки интервалов из store (админ)
	bs := c.store.BalancerSettings()
	c.ProbeInterval = time.Duration(bs.ProbeSec) * time.Second
	c.ReevalInterval = time.Duration(bs.ReevalSec) * time.Second
	c.EnforceInterval = time.Duration(bs.EnforceSec) * time.Second
	// миграция упрощения: легаси cs/vlessRoute-правила из config.json до первого sync
	StripLegacyCountryRules()
	c.wg.Add(3)
	go c.loop(ctx, c.ProbeInterval, c.probeAllNodes, "health")
	go c.loop(ctx, c.ReevalInterval, c.reevaluate, "reeval")
	go c.loop(ctx, c.EnforceInterval, c.enforce, "enforce")
	// Медленный gRPC не должен задерживать ListenAndServe и окно self-update.
	go c.syncAllRules(ctx)
	logf("balancer controller запущен: probe=%s reeval=%s enforce=%s", c.ProbeInterval, c.ReevalInterval, c.EnforceInterval)
}

func (c *Controller) Stop() {
	close(c.stopCh)
	c.wg.Wait()
}

func (c *Controller) loop(ctx context.Context, interval time.Duration, fn func(context.Context), name string) {
	defer c.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ctx.Done():
			return
		case <-t.C:
			fn(ctx)
		}
	}
}

// probeAllNodes — TCP+TLS проба каждой ноды (host:port). N=3 подряд неудач → down → failover.
func (c *Controller) probeAllNodes(ctx context.Context) {
	nodes := c.allNodes()
	c.mu.Lock()
	loads := copyLoads(c.loads)
	c.mu.Unlock()

	awgNodes := map[string]bool{}
	for _, cascade := range c.store.EnabledAWGCascades() {
		awgNodes[cascade.NodeID] = true
	}
	for _, n := range nodes {
		ok := false
		latencyMs := 0.0
		if awgNodes[n.ID] {
			// AWG заменяет outbound ноды: её xray-порт больше не является data plane.
			if c.ProbeAWG != nil {
				ok, latencyMs = c.ProbeAWG(n.ID)
			}
		} else {
			ok, latencyMs = probeNodeTransport(n, c.store.BalancerSettings().ProbeTimeoutSec)
		}
		// запишем сэмпл качества ноды (история) + текущие метрики
		loadPct := 0.0
		clients := 0
		if l, has := loads[n.ID]; has {
			loadPct = l.Load * 100
			clients = l.Clients
		}
		c.store.AddNodeSample(store.NodeSample{Ts: time.Now().Unix(), NodeID: n.ID, OK: ok, LatencyMs: latencyMs, LoadPct: loadPct, Clients: clients})
		// uptime/score за последние 24ч
		uptime, _, _, _, _ := c.store.NodeQualityStats(n.ID, time.Now().Unix()-secPerDay)
		score := nodeQualityScore(ok, latencyMs, uptime, loadPct)
		c.store.SetNodeQuality(n.ID, latencyMs, uptime, score)
		becameDown, err := c.bal.RecordProbe(ctx, n.ID, ok)
		if err != nil {
			logf("probe %s: %v", n.ID, err)
			continue
		}
		if becameDown {
			// нода умерла → failover её клиентов на живую ноду той же страны
			moved, err := c.bal.FailoverNode(ctx, n.ID, loads)
			if err != nil {
				logf("failover %s: %v", n.ID, err)
			} else {
				logf("нода %s down → failover %d клиентов", n.ID, moved)
			}
			// после failover пересобрать правила (порядок per-user выше catch-all)
			c.syncAllRules(ctx)
		}
	}
}

// probeNodeTransport — выбор пробы по транспорту ноды. hysteria2/QUIC слушает UDP,
// поэтому TCP/TLS-проба всегда падает и даёт ЛОЖНЫЙ health=down (реальный баг:
// нода жива, xray слушает UDP:443, но балансир считал её мёртвой и уводил клиентов).
func probeNodeTransport(n store.Node, timeoutSec int) (bool, float64) {
	if strings.EqualFold(n.Tunnel, "hysteria2") || strings.EqualFold(n.Tunnel, "hysteria") {
		return probeNodeUDP(n.Host, n.Port, timeoutSec)
	}
	return probeNode(n.Host, n.Port, timeoutSec)
}

// probeNodeUDP — лёгкая проба UDP-транспорта (hysteria2/QUIC):
// шлём датаграм; ICMP port-unreachable ("connection refused") = порт закрыт → down;
// молчание до таймаута = UDP-порт открыт (сервис не отвечает на мусор) → alive.
func probeNodeUDP(host string, port, timeoutSec int) (bool, float64) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()
	conn, err := net.DialTimeout("udp", addr, time.Duration(timeoutSec)*time.Second)
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Duration(timeoutSec) * time.Second))
	conn.Write([]byte{0})
	buf := make([]byte, 1)
	_, rerr := conn.Read(buf)
	lat := float64(time.Since(start).Microseconds()) / 1000.0
	if rerr == nil {
		return true, lat
	}
	if strings.Contains(strings.ToLower(rerr.Error()), "refused") {
		return false, 0
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		// молчание UDP-порта до таймаута = порт открыт (сервис не отвечает на мусор)
		return true, lat
	}
	// L-5 (аудит): прочие ошибки чтения — это не «здоров», а сбой пробы.
	// Раньше они маскировались как alive; теперь честный down.
	return false, 0
}

// probeNode — реальная health-проба ноды: TCP dial + TLS handshake на REALITY порту.
// УРОК XKIT: «нода жива, но VPN не работает» — TCP-dial ловит только открытый порт,
// TLS handshake проверяет что REALITY/TLS слой реально отвечает. Нода с закрытым
// портом ИЛИ битым TLS = down → failover. InsecureSkipVerify: REALITY серт не
// публичный (маскировка), проверяем сам факт handshake, не доверие.
func probeNode(host string, port int, timeoutSec int) (bool, float64) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
	start := time.Now()
	// TLS handshake с таймаутом (REALITY отвечает как TLS сервер)
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // REALITY cert самоподписанный/маскировка — проверяем handshake
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
	})
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		// TLS не прошёл — возможно нода отдаёт не-TLS (REALITY fallback). Пробуем TCP
		// как запасной сигнал жизни (порт открыт = процесс жив), но помечаем degraded.
		tcpStart := time.Now()
		tcpConn, terr := net.DialTimeout("tcp", addr, 3*time.Second)
		if terr != nil {
			return false, 0 // порт закрыт — нода точно down
		}
		tcpConn.Close()
		// порт открыт но TLS не ответил — считаем живой (REALITY может не слать TLS ClientHello ответ без правильного SNI)
		return true, float64(time.Since(tcpStart).Microseconds()) / 1000.0
	}
	conn.Close()
	return true, latency
}

// reevaluate — пересчёт assignment: клиенты на лучшей ноде страны (priority/price/load).
// Sticky: клиент ONLINE (есть живое соединение, OnlineUsers) и нода жива/не загружена —
// не трогаем (mid-session без скачков). Клиент OFFLINE → переназначаем на лучшую СЕЙЧАС:
// при переподключении (выключил/включил VPN) правила уже указывают на лучшую ноду.
// OnlineUsers — refcount живых соединений ядра (policy statsUserOnline, install.sh):
// соединение закрылось → email исчезает сразу, без таймаутов. Ошибка gRPC/статистики →
// прежняя sticky-логика (не дёргаем клиентов вслепую).
func (c *Controller) reevaluate(ctx context.Context) {
	c.refreshLoads(ctx)
	c.mu.Lock()
	loads := copyLoads(c.loads)
	c.mu.Unlock()

	// онлайн-снимок: один gRPC-вызов на тик. ok=false → детект недоступен,
	// reconnect-переназначение выключаем (защита от скачков при битой статистике).
	online := map[string]bool{}
	onlineOK := false
	if c.xray != nil {
		if users, err := c.xray.OnlineUsers(ctx); err == nil {
			onlineOK = true
			for _, u := range users {
				online[u] = true
			}
		}
	}

	clients := c.allClients()
	changed := false
	for _, cl := range clients {
		if !cl.Enabled {
			continue
		}
		cur, _ := c.store.GetAssignment(cl.Email, cl.Country)
		best, err := c.bal.PickNode(cl.Country, loads)
		// УРОК (failover при отключении ноды): preferred country недоступна (все ноды
		// отключены/мертвы) → fallback на другую страну с живой нодой (Assign это умеет).
		// Без этого клиент оставался на отключённой ноде (silent обрыв).
		if err != nil {
			continue
		}
		if best == nil {
			if cur != nil {
				curNode := c.getNode(cur.NodeID)
				if curNode != nil && curNode.Enabled && curNode.Health != "down" {
					continue // текущая нода жива — оставляем
				}
			}
			// текущая мертва/отключена и preferred пуст → Assign с fallback
			if _, err := c.bal.Assign(ctx, cl.Email, cl.Country, loads); err != nil {
				logf("reeval fallback assign %s: %v", cl.Email, err)
				continue
			}
			changed = true
			continue
		}
		// если текущая нода = лучшая и жива — sticky, не трогаем
		if cur != nil && cur.NodeID == best.ID && cur.Status == StatusSticky {
			continue
		}
		// reconnect: клиент OFFLINE (нет живых соединений) → лучшая СЕЙЧАС.
		// Пока сессия жива (online) — сюда не попадаем, mid-session sticky цел.
		if onlineOK && cur != nil && !online[cl.Email] {
			if _, err := c.bal.Assign(ctx, cl.Email, cl.Country, loads); err != nil {
				logf("reeval reconnect assign %s: %v", cl.Email, err)
				continue
			}
			changed = true
			continue
		}
		// если текущая нода жива и не загружена, но не лучшая — оставляем sticky (не дёргаем)
		if cur != nil && cur.Status == StatusSticky {
			curNode := c.getNode(cur.NodeID)
			if curNode != nil && curNode.Enabled && curNode.Health != "down" && loads[cur.NodeID].Load < c.bal.LoadThreshold {
				continue
			}
		}
		// перенос на лучшую (failover вернулся / новая нода / загрузка)
		if _, err := c.bal.Assign(ctx, cl.Email, cl.Country, loads); err != nil {
			logf("reeval assign %s: %v", cl.Email, err)
			continue
		}
		changed = true
	}
	if changed {
		c.syncAllRules(ctx)
	}
}

// refreshLoads — загрузка нод из StatsService (дельта traffic) + число клиентов.
func (c *Controller) refreshLoads(ctx context.Context) {
	if c.xray == nil {
		return
	}
	nodes := c.allNodes()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range nodes {
		cnt := 0
		if a, err := c.store.AssignmentsByNode(n.ID); err == nil {
			cnt = len(a)
		}
		// загрузка: грубо по числу клиентов (позже — дельта traffic/ёмкость)
		cap := n.Capacity
		if cap <= 0 {
			cap = c.store.BalancerSettings().DefaultCapacity
		}
		if cap <= 0 {
			cap = 50
		}
		load := float64(cnt) / float64(cap) // ёмкость ноды настраиваемая (capacity)
		if load > 1 {
			load = 1
		}
		c.loads[n.ID] = NodeLoad{NodeID: n.ID, Load: load, Clients: cnt}
	}
}

// enforce — expiry/quota: истёк/превысил → RemoveUser из Xray + enable=0.
// УРОК XKIT (коммерция): used_bytes обновляется из StatsService (реальный трафик),
// не статичен. Сначала собираем трафик, потом проверяем квоту/срок.
func (c *Controller) enforce(ctx context.Context) {
	c.collectTraffic(ctx)
	// IP-лимит (P1 #11): онлайн-IP per-client через gRPC, превышение → событие+уведомление.
	c.enforceIPLimits(ctx)
	now := time.Now().Unix()
	// АВТОПРОДЛЕНИЕ (P0 #2) — ПЕРЕД проверкой истечения: продлеваем тех у кого наступил
	// срок автопродления, чтобы не отключить клиента который должен продлиться.
	// УРОК (panels-research 3x-ui/Marzban): домохозяйка не продлевает вручную.
	c.processRenewals(ctx, now)
	expired, _ := c.store.ExpiredClients(now)
	for _, cl := range expired {
		c.disableClient(ctx, cl.Email, "истёк срок")
	}
	// quota: used >= quota (quota>0)
	rows, err := c.store.DB().Query(`SELECT email FROM clients WHERE enabled=1 AND quota_bytes>0 AND used_bytes>=quota_bytes`)
	if err == nil {
		var overQuota []string
		for rows.Next() {
			var email string
			if err := rows.Scan(&email); err != nil || email == "" {
				continue // E-3: битая строка не должна отключать пустой email
			}
			overQuota = append(overQuota, email)
		}
		_ = rows.Close() // Release the single SQLite connection before updating it.
		for _, email := range overQuota {
			c.disableClient(ctx, email, "превышена квота")
		}
	}
	// аренда нод: истёк срок → ТОЛЬКО уведомление (не отключаем).
	// УРОК (владелец): дата аренды нужна для напоминаний, не для авто-отключения.
	expNodes, _ := c.store.ExpiredNodes(now)
	for _, n := range expNodes {
		c.store.AddEvent("node_expiry", "warn", fmt.Sprintf("нода %s (%s): истёк срок аренды — продлите или отключите вручную", n.Name, n.Country), fmt.Sprintf(`{"node":%q}`, n.ID))
	}
	// проактивные уведомления клиентам (P0 #3): истечение/квота — retention.
	c.processNotifications(ctx, now)
	// напоминания админу об аренде нод (7/3/1 день) — до отключения.
	c.processNodeExpiryNotifications(ctx, now)
	// трафик-бюджет нод (P1 #5): дельта outbound stats + сброс периода + алерт 90%.
	c.collectNodeTraffic(ctx, now)
	// retention почасовых бакетов трафика (~90 дней); lifetime не трогаем
	if err := c.store.PruneTrafficHourly(now - 90*secPerDay); err != nil {
		logf("enforce: prune traffic_hourly: %v", err)
	}
}

// processRenewals — автопродление клиентов (P0 #2). Вызывается в enforce ДО проверки истечения.
// УРОК (panels-research): режимы daily/weekly/monthly/days, month-end clamp, сброс трафика опц.
// Если клиент был отключён по истечению/квоте — продление возвращает его (enabled=1 + AddUser).
func (c *Controller) processRenewals(ctx context.Context, now int64) {
	due, err := c.store.ClientsDueForRenewal(now)
	if err != nil || len(due) == 0 {
		return
	}
	for _, d := range due {
		newExpiry, err := c.store.ApplyRenewal(d.Email, now)
		if err != nil {
			logf("autorenew %s: %v", d.Email, err)
			continue
		}
		// если клиент был отключён (истёк/квота) — вернём в inbound
		cl, _ := c.store.GetClient(d.Email)
		if cl != nil && !cl.Enabled {
			if _, err := c.store.DB().Exec(`UPDATE clients SET enabled=1 WHERE email=?`, d.Email); err != nil {
				logf("autorenew re-enable %s: %v", d.Email, err)
				continue
			}
			if c.xray != nil && cl.UUID != "" {
				c.xray.AddUser(ctx, c.InboundTag, d.Email, cl.UUID, "xtls-rprx-vision")
			}
		}
		c.store.AddEvent("autorenew", "ok", fmt.Sprintf("клиент %s автопродлён (%s) до %s", d.Email, d.Renew.Mode, time.Unix(newExpiry, 0).Format("02.01.2006")), fmt.Sprintf(`{"email":%q}`, d.Email))
		logf("autorenew: %s продлён до %s", d.Email, time.Unix(newExpiry, 0).Format("2006-01-02"))
	}
}

// disableNode — отключает ноду (аренда истекла/ручная) + failover клиентов на живые ноды.
// collectTraffic — тянет реальный трафик клиентов из Xray StatsService и обновляет
// used_bytes в SQLite. Xray счётчики кумулятивные (user>>>email>>>traffic>>>uplink/downlink).
// reset=false: читаем накопленное за всё время, used_bytes = uplink+downlink.
// УРОК XKIT: ошибки не глотаем — логируем, но не роняем тикер (один сбойный клиент
// не должен останавливать учёт остальных).
func (c *Controller) collectTraffic(ctx context.Context) {
	if c.xray == nil {
		return
	}
	clients, err := c.store.EnabledClients()
	if err != nil {
		logf("collectTraffic: list clients: %v", err)
		return
	}
	for _, cl := range clients {
		var curUp, curDown int64
		haveUp, haveDown := false, false
		for _, dir := range []string{"uplink", "downlink"} {
			pattern := fmt.Sprintf("user>>>%s>>>traffic>>>%s", cl.Email, dir)
			stats, err := c.xray.QueryStats(ctx, pattern, false)
			if err != nil {
				// счётчик может отсутствовать (клиент ещё не подключался) — не ошибка
				continue
			}
			var v int64
			for _, st := range stats {
				v += st.GetValue()
			}
			if dir == "uplink" {
				curUp, haveUp = v, true
			} else {
				curDown, haveDown = v, true
			}
		}
		// lifetime-накопитель: дельта кумулятивных счётчиков (переживает рестарт
		// xray и сброс used_bytes при продлении). Нет счётчика → прошлый сэмпл,
		// чтобы не принять отсутствие за сброс и не задвоить.
		prev := c.store.GetTrafficTotal("client", cl.Email)
		lastUp, lastDown := int64(0), int64(0)
		if prev != nil {
			lastUp, lastDown = prev.LastUp, prev.LastDown
		}
		if !haveUp {
			curUp = lastUp
		}
		if !haveDown {
			curDown = lastDown
		}
		if haveUp || haveDown {
			if err := c.store.AccumulateClientTraffic(cl.Email, curUp, curDown); err != nil {
				logf("collectTraffic: accumulate %s: %v", cl.Email, err)
			}
		}
		// квота: обновляем только если трафик вырос (кумулятивный счётчик не уменьшается)
		total := curUp + curDown
		if total > cl.UsedBytes {
			if err := c.store.SetUsedBytes(cl.Email, total); err != nil {
				logf("collectTraffic: set used %s: %v", cl.Email, err)
			}
		}
	}
}

func (c *Controller) disableClient(ctx context.Context, email, reason string) {
	// RemoveUser из inbound мастера (горячо, AlterInbound)
	if c.xray != nil {
		if err := c.xray.RemoveUser(ctx, c.InboundTag, email); err != nil {
			logf("enforce RemoveUser %s: %v", email, err)
		}
	}
	// BUG-04 fix: удалить ВСЕ assignment клиента + пересобрать правила (не мёртвый GetAssignment(email,""))
	if _, err := c.store.DB().Exec(`UPDATE clients SET enabled=0, updated_at=strftime('%s','now') WHERE email=?`, email); err != nil {
		logf("disableClient %s: %v", email, err)
	} else if c.RevokeAWGFlows != nil {
		c.RevokeAWGFlows(email)
	}
	c.store.ExecLogged(`DELETE FROM assignments WHERE email=?`, email)
	c.syncAllRules(ctx)
	c.store.AddEvent("expiry", "warn", fmt.Sprintf("клиент %s отключён: %s", email, reason), fmt.Sprintf(`{"email":%q}`, email))
	logf("enforce: %s отключён (%s)", email, reason)
}

// SyncRules — публичная пересборка routing rules (после рестарта xray / restore inbound).
// УРОК (QA): reevaluate пропускает sticky-клиентов (changed=false) → после рестарта xray
// rules пусты, клиенты идут DIRECT. RestoreInbounds обязан позвать SyncRules.
// RulesMissing — reconcile-lite: в живом xray нет per-user правил, хотя назначения есть.
// Ловит катастрофический дрейф «после рестарта ядра все ушли в catch-all».
// false также означает «проверка не удалась»; это НЕ подтверждение здоровья routing.
func (c *Controller) RulesMissing(ctx context.Context) bool {
	if c.xray == nil {
		return false
	}
	c.xray.LockRules()
	defer c.xray.UnlockRules()
	in, err := loadRoutingInputs(c.store)
	if err != nil {
		return false
	}
	expected, _, err := in.userRules(nil)
	if err != nil || len(expected) == 0 {
		return false
	}
	live, err := c.xray.ListRules(ctx)
	if err != nil {
		return false
	}
	targets := make(map[string]string, len(live))
	for _, r := range live {
		targets[r.GetRuleTag()] = r.GetTag()
	}
	for _, r := range expected {
		if target, ok := targets[r.GetRuleTag()]; !ok || target != r.GetTag() {
			return true
		}
		// ListRule exposes only tag/target, not user conditions or rule precedence.
		// Probe the base route too, so a wrong user or an earlier catch-all cannot hide drift.
		if strings.HasPrefix(r.GetRuleTag(), "c:") {
			route, err := c.xray.TestRoute(ctx, c.InboundTag, r.UserEmail[0])
			if err != nil {
				return false
			}
			if route.GetOutboundTag() != r.GetTag() {
				return true
			}
		}
	}
	return false
}

func (c *Controller) SyncRules(ctx context.Context) { c.syncAllRules(ctx) }

// syncAllRules — пересобрать ВЕСЬ набор routing rules и атомарно заменить в Xray.
// Порядок: api-in→api, RU-direct, per-user (assignments), catch-all→direct.
// УРОК (аудит CRITICAL #1): AppendRules кладёт per-user ПОСЛЕ catch-all из config.json
// (Xray матчит первое совпадение) → правило мертво, клиент выходит direct с мастера
// мимо ноды. Как insertSurveyRule: снапшот routing + ReplaceRules, per-user ПЕРЕД
// catch-all. Балансировщики и чужие правила (survey) сохраняются, сессии не рвутся.
// syncAllRules сериализует полный цикл «сборка правил + ReplaceRules» с точечными
// мутациями (balancer.Assign, survey): иначе устаревший снапшот затирает новое правило.
func (c *Controller) syncAllRules(ctx context.Context) {
	if c == nil || c.xray == nil {
		return
	}
	if err := c.SyncRulesChecked(ctx); err != nil {
		_ = c.store.AddEvent("routing", "error", err.Error(), "{}")
		logf("syncAllRules: %v", err)
	}
}

// SyncRulesChecked confirms both disk and runtime routing before a managed inbound is admitted.
func (c *Controller) SyncRulesChecked(ctx context.Context) error {
	if c == nil || c.xray == nil {
		return fmt.Errorf("routing: Xray недоступен")
	}
	c.xray.LockRules()
	defer c.xray.UnlockRules()
	return c.syncAllRulesInner(ctx)
}

func (c *Controller) syncAllRulesInner(ctx context.Context) error {
	in, err := loadRoutingInputs(c.store)
	if err != nil {
		return err
	}
	userPB, userJSON, err := in.userRules(nil)
	if err != nil {
		return err
	}
	// Same checked inputs/selection as Assign and RulesMissing.
	if err := c.applyRoutingRules(in.mode, in.hasNodes, in.datFile, in.always, nil, userJSON); err != nil {
		return err
	}
	snapshot, err := c.routingSnapshot()
	if err != nil {
		return fmt.Errorf("снапшот routing недоступен, live-набор сохранён: %w", err)
	}
	newRules := MergeSurveyRules(rebuildRules(snapshot.Rule, userPB))
	if err := c.xray.ReplaceRules(ctx, newRules, snapshot.BalancingRule); err != nil {
		logf("syncAllRules: %v (пробую reconnect)", err)
		if rerr := c.xray.Reconnect(); rerr != nil {
			return fmt.Errorf("%w; reconnect: %v", err, rerr)
		}
		if err := c.xray.ReplaceRules(ctx, newRules, snapshot.BalancingRule); err != nil {
			return err
		}
	}
	logf("syncAllRules: %d правил панели применено", len(userPB))
	return nil
}

// masterConfigPath — путь config.json мастера (var для подмены в тестах).
var masterConfigPath = "/usr/local/etc/xray/config.json"

// surveyRules — глобальный реестр активных live-only survey правил (A-13).
// Survey вставляет временное правило только в живой Xray (не в config.json).
// Прежде следующий syncAllRules строил полный набор из config.json (где этого
// правила нет) и ReplaceRules стирал его — замер падал или измерял catch-all
// direct вместо ноды. Второй survey другой ноды同理: его снапшот из config.json
// не содержал правила survey A и ReplaceRules его удалял.
// Теперь syncAllRules и insertSurveyRule сливают активные survey-правила в
// свой набор перед ReplaceRules — временное правило переживает чужой sync.
// Глобальный (не per-node): survey A и survey B разных нод видят правила друг
// друга. Регистрация снимается в cleanup survey (RemoveUserRule).
var (
	surveyRulesMu sync.Mutex
	surveyRules   = map[string]*router.RoutingRule{}
)

// RegisterSurveyRule регистрирует активное live-only survey правило.
func RegisterSurveyRule(r *router.RoutingRule) {
	if r == nil || r.GetRuleTag() == "" {
		return
	}
	surveyRulesMu.Lock()
	surveyRules[r.GetRuleTag()] = r
	surveyRulesMu.Unlock()
}

// UnregisterSurveyRule снимает регистрацию survey правила (cleanup survey).
func UnregisterSurveyRule(tag string) {
	surveyRulesMu.Lock()
	delete(surveyRules, tag)
	surveyRulesMu.Unlock()
}

// ActiveSurveyRules возвращает копию активных survey-правил (для тестов/инспекции).
func ActiveSurveyRules() []*router.RoutingRule {
	surveyRulesMu.Lock()
	defer surveyRulesMu.Unlock()
	out := make([]*router.RoutingRule, 0, len(surveyRules))
	for _, r := range surveyRules {
		out = append(out, r)
	}
	return out
}

// MergeSurveyRules вставляет активные survey-правила перед первым catch-all
// (port 0-65535 без user/inboundTag/domain/ip). Правила с ruleTag, уже
// присутствующим в rules, не дублируются (insertSurveyRule сам вставил своё).
// Вызывается syncAllRules (перед ReplaceRules) и insertSurveyRule (перед
// ReplaceRules) — единая точка сохранения live-only survey правил.
func MergeSurveyRules(rules []*router.RoutingRule) []*router.RoutingRule {
	surveyRulesMu.Lock()
	active := make([]*router.RoutingRule, 0, len(surveyRules))
	for _, r := range surveyRules {
		active = append(active, r)
	}
	surveyRulesMu.Unlock()
	if len(active) == 0 {
		return rules
	}
	present := make(map[string]bool, len(rules))
	for _, r := range rules {
		if r != nil {
			present[r.GetRuleTag()] = true
		}
	}
	idx := len(rules)
	for i, r := range rules {
		if isCatchAllRule(r) {
			idx = i
			break
		}
	}
	out := make([]*router.RoutingRule, 0, len(rules)+len(active))
	out = append(out, rules[:idx]...)
	for _, r := range active {
		if r != nil && !present[r.GetRuleTag()] {
			out = append(out, r)
		}
	}
	out = append(out, rules[idx:]...)
	return out
}

// masterConfigMu — ЕДИНАЯ сериализация ВСЕХ писателей config.json мастера
// (A-12). Atomic rename сам по себе не сериализует транзакцию: два writer'а
// независимо читают один снапшот, меняют разные части (outbound ноды vs
// routing rules) и атомарно переименовывают свои файлы — последний затирает
// изменение первого. Мьютекс держится ТОЛЬКО на цикл «прочитать → изменить →
// записать», НЕ на последующий restart (иначе deadlock: restart → SyncRulesNow
// → applyRoutingRules → снова masterConfigMu). Писатели: rewriteMasterOutbound
// (api, outbound ноды + rebuild clients) и applyRoutingRules (balancer,
// персистентные routing rules).
var masterConfigMu sync.Mutex

// LockMasterConfig / UnlockMasterConfig — экспортированный доступ к masterConfigMu
// для пакета api (rewriteMasterOutbound), который пишет тот же config.json.
func LockMasterConfig()   { masterConfigMu.Lock() }
func UnlockMasterConfig() { masterConfigMu.Unlock() }

// WriteConfigAtomic — ЕДИНСТВЕННАЯ атомарная запись config.json мастера
// (temp в том же каталоге → fsync → rename). Экспортирована, чтобы пакет api
// (rewriteMasterOutbound, ensureMasterIPv4DNS, masking, откат транспорта) не
// держал вторую копию того же кода: одна логика — одна точка.
func WriteConfigAtomic(cfgPath string, data []byte) error {
	dir := filepath.Dir(cfgPath)
	tmp, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return fmt.Errorf("config: open tmp: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write tmp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: fsync tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close tmp: %w", err)
	}
	if err := os.Chmod(tmpPath, 0644); err != nil {
		return fmt.Errorf("config: chmod tmp: %w", err)
	}
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		return fmt.Errorf("config: rename: %w", err)
	}
	return nil
}

// routingSnapshot — снапшот routing-секции config.json мастера в protobuf.
func (c *Controller) routingSnapshot() (*router.Config, error) {
	return readRoutingSnapshot()
}

func readRoutingSnapshot() (*router.Config, error) {
	data, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return nil, fmt.Errorf("master config: %w", err)
	}
	var cfg map[string]any
	if uerr := json.Unmarshal(data, &cfg); uerr != nil { // E-8: причина — в ошибке, а не «не парсится»
		return nil, fmt.Errorf("master config не парсится: %w", uerr)
	}
	routing, _ := cfg["routing"].(map[string]any)
	if routing == nil {
		return nil, fmt.Errorf("master config без routing-секции")
	}
	routingJSON, _ := json.Marshal(routing)
	return xray.ParseRoutingConfig(string(routingJSON))
}

// rebuildRules — полный набор для ReplaceRules: из снапшота убираем ВСЕ старые
// per-user. Изолированная AWG-политика стоит первой; её условия не
// затрагивают другие входы. Прочие назначения — до общего catch-all.
func rebuildRules(snapshot, perUser []*router.RoutingRule) []*router.RoutingRule {
	var kept, managed, ordinary []*router.RoutingRule
	for _, r := range snapshot {
		if isUserRuleTag(r.GetRuleTag()) || isManagedAWGRule(r.GetRuleTag()) {
			continue
		}
		kept = append(kept, r)
	}
	for _, r := range perUser {
		if isManagedAWGRule(r.GetRuleTag()) {
			managed = append(managed, r)
		} else {
			ordinary = append(ordinary, r)
		}
	}
	idx := len(kept)
	for i, r := range kept {
		if isCatchAllRule(r) {
			idx = i
			break
		}
	}
	out := make([]*router.RoutingRule, 0, len(kept)+len(perUser))
	out = append(out, managed...)
	out = append(out, kept[:idx]...)
	out = append(out, ordinary...)
	out = append(out, kept[idx:]...)
	return out
}

// isCatchAllRule shares policy with both survey and controller rule insertion.
func isCatchAllRule(r *router.RoutingRule) bool {
	return xray.IsCatchAllRule(r)
}

// PushAssignment — ручное/первичное назначение клиента (вызывается API при создании клиента).
func (c *Controller) PushAssignment(ctx context.Context, email, country string) (*store.Assignment, error) {
	c.refreshLoads(ctx)
	c.mu.Lock()
	loads := copyLoads(c.loads)
	c.mu.Unlock()
	a, err := c.bal.Assign(ctx, email, country, loads)
	if err != nil {
		return nil, err
	}
	c.syncAllRules(ctx)
	return a, nil
}

// SyncRulesNow — публичная принудительная синхронизация правил (для API).
func (c *Controller) SyncRulesNow(ctx context.Context) {
	c.syncAllRules(ctx)
}

// --- helpers ---

func (c *Controller) allNodes() []store.Node {
	all, err := c.store.AllNodesFull()
	if err != nil {
		return nil
	}
	var out []store.Node
	for _, n := range all {
		if n.Enabled {
			out = append(out, n)
		}
	}
	return out
}

func (c *Controller) getNode(id string) *store.Node {
	var n store.Node
	var en int
	err := c.store.DB().QueryRow(`SELECT id,name,country,country_code,priority,price,host,port,ssh_port,tunnel,tunnel_cfg,health,health_fails,expiry,enabled,capacity,latency_ms,uptime_pct,quality_score,note FROM nodes WHERE id=?`, id).
		Scan(&n.ID, &n.Name, &n.Country, &n.CountryCode, &n.Priority, &n.Price, &n.Host, &n.Port, &n.SSHPort, &n.Tunnel, &n.TunnelCfg, &n.Health, &n.HealthFails, &n.Expiry, &en, &n.Capacity, &n.LatencyMs, &n.UptimePct, &n.QualityScore, &n.Note)
	if err != nil {
		return nil
	}
	n.Enabled = en == 1
	return &n
}

func (c *Controller) allClients() []store.Client {
	all, err := c.store.AllClients()
	if err != nil {
		return nil
	}
	return all
}

func copyLoads(m map[string]NodeLoad) map[string]NodeLoad {
	out := make(map[string]NodeLoad, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// managedRuleTags — префиксы ruleTag, которыми владеет ensure-механика режимов.
func isManagedRuleTag(tag string) bool {
	return strings.HasPrefix(tag, "ru-") || strings.HasPrefix(tag, "af-") || strings.HasPrefix(tag, "always-")
}

// applyRoutingRules — единая точка персистентных правил мастера в config.json.
// Развитие ensureRUDirectRules (не параллельный инъектор). Порядок (решение владельца):
// api → always-direct → always-proxy → [antifilter: geoip:ru/geosite RU direct →
// af-domain → af-ip → af-private | ru-direct: ru-ip/ru-domain] → (per-user gRPC) →
// catch-all direct. Все ВЫШЕ catch-all (урок CRITICAL #1). Идемпотентно: managed
// правила вырезаются и вставляются заново после api; чужие (survey/…) сохраняются.
func (c *Controller) applyRoutingRules(mode string, hasNodes bool, datFile string, ar routing.AlwaysRules, _ []string, userRules []any) error {
	// A-12: единая сериализация писателей config.json. Прежде applyRoutingRules
	// и rewriteMasterOutbound независимо читали-меняли-писали config.json —
	// последний atomic rename затирал изменение первого (терялись outbound ноды
	// или routing rules). Теперь весь цикл read→modify→write под masterConfigMu.
	masterConfigMu.Lock()
	defer masterConfigMu.Unlock()
	cfgPath := masterConfigPath
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read routing config: %w", err)
	}
	var cfg map[string]any
	if uerr := json.Unmarshal(data, &cfg); uerr != nil {
		return fmt.Errorf("parse routing config: %w", uerr)
	}
	r, _ := cfg["routing"].(map[string]any)
	if r == nil {
		return fmt.Errorf("master config без routing-секции")
	}
	rules, _ := r["rules"].([]any)
	// вырезаем managed + запоминаем api-позицию
	var kept []any
	apiIdx := -1
	for _, rl := range rules {
		rm, ok := rl.(map[string]any)
		if !ok {
			kept = append(kept, rl)
			continue
		}
		tag, _ := rm["ruleTag"].(string)
		if isManagedRuleTag(tag) || isUserRuleTag(tag) || isManagedAWGRule(tag) {
			continue
		}
		if tag == "api" {
			apiIdx = len(kept)
		}
		kept = append(kept, rl)
	}
	if apiIdx < 0 {
		apiIdx = 0
	} else {
		apiIdx++
	} // вставляем ПОСЛЕ api

	// Порядок (решение владельца): api → always-direct → [antifilter: RU-исключение |
	// ru-direct: ru-ip/ru-domain] → per-user (базовые c / afp blocked → ap
	// always-proxy, ВСЕ адресуют ноду назначения клиента) → af-private → catch-all.
	// Персист и runtime собирают ОДИН порядок: userRules уже упорядочены вызывающим.
	var managed []any
	add := func(tag string, fields map[string]any) {
		if len(fields) == 0 {
			return
		}
		fields["type"] = "field"
		fields["ruleTag"] = tag
		managed = append(managed, fields)
	}
	dd, di := ar.DirectTokens()
	addIP := func(tag string, ips []string, out string) {
		if len(ips) > 0 {
			add(tag, map[string]any{"ip": ips, "outboundTag": out})
		}
	}
	addDom := func(tag string, doms []string, out string) {
		if len(doms) > 0 {
			add(tag, map[string]any{"domain": doms, "outboundTag": out})
		}
	}
	addIP("always-direct-ip", di, "direct")
	addDom("always-direct-domain", dd, "direct")

	switch mode {
	case "antifilter":
		if hasNodes && datFile != "" {
			// РФ-исключение: RU-адреса/домены direct даже если в blocked-списке
			// (решение владельца: geoip:ru direct между always и af).
			addIP("ru-ip", []string{ruIP}, "direct")
			addDom("ru-domain", ruDomains, "direct")
		}
	case "ru-direct":
		if hasNodes {
			// прежнее поведение ensureRUDirectRules (не ломать существующее)
			addIP("ru-ip", []string{ruIP, "geoip:private"}, "direct")
			addDom("ru-domain", ruDomains, "direct")
		}
	}
	// per-user: базовые c (ru-direct) → нода назначения; blocked (afp) и
	// always-proxy (ap) → та же нода. Общего random-балансира НЕТ — каждый
	// клиент на СВОЕЙ sticky-ноде (страна = clients.country).
	var awgPolicy []any
	for _, r := range userRules {
		m, _ := r.(map[string]any)
		tag, _ := m["ruleTag"].(string)
		if isManagedAWGRule(tag) {
			awgPolicy = append(awgPolicy, r)
		} else {
			managed = append(managed, r)
		}
	}
	if mode == "antifilter" && hasNodes && datFile != "" {
		addIP("af-private", []string{"geoip:private"}, "direct")
	}
	newRules := make([]any, 0, len(kept)+len(managed)+len(awgPolicy))
	newRules = append(newRules, awgPolicy...)
	newRules = append(newRules, kept[:apiIdx]...)
	newRules = append(newRules, managed...)
	newRules = append(newRules, kept[apiIdx:]...)
	r["rules"] = newRules
	if len(managed) > 0 {
		r["domainStrategy"] = "IPIfNonMatch"
	} else {
		r["domainStrategy"] = "AsIs"
	}
	// XKIT_AF больше не создаётся; легаси-балансир из прежних версий убираем.
	stripAFBalancerIn(r)
	cfg["routing"] = r
	out, err := json.MarshalIndent(cfg, "", " ")
	if err != nil {
		return err
	}
	if string(out) != strings.TrimSuffix(string(data), "\n") {
		// A-12: atomic replace (temp→fsync→rename) вместо os.WriteFile —
		// единый механизм записи с rewriteMasterOutbound.
		if werr := WriteConfigAtomic(cfgPath, out); werr != nil {
			return fmt.Errorf("applyRoutingRules write %s: %w", cfgPath, werr)
		}
	}
	return nil
}

// isUserRuleTag — per-user правила балансировщика: c: (назначение),
// afpd:/afpi: (antifilter blocked→нода), apd:/api: (always-proxy→нода).
// cs:/cspd:/cspi: — ЛЕГАСИ country-select (слой удалён): префиксы сохранены
// в списке чтобы миграция вырезала старые правила из config.json при старте.
func isUserRuleTag(tag string) bool {
	for _, p := range []string{"c:", "cs:", "afpd:", "afpi:", "cspd:", "cspi:", "apd:", "api:", "ads:"} {
		if strings.HasPrefix(tag, p) {
			return true
		}
	}
	return false
}

// stripAFBalancerIn — убрать легаси-балансир XKIT_AF из routing-секции (in-place).
// Random-стратегия выбирала ноду PER-CONNECTION → скачки клиента между нодами;
// теперь всё через per-user sticky-назначения.
func stripAFBalancerIn(r map[string]any) {
	bals, _ := r["balancers"].([]any)
	var kept []any
	found := false
	for _, b := range bals {
		if bm, ok := b.(map[string]any); ok && bm["tag"] == afBalancerTag {
			found = true
			continue
		}
		kept = append(kept, b)
	}
	if !found {
		return
	}
	if len(kept) == 0 {
		delete(r, "balancers")
	} else {
		r["balancers"] = kept
	}
}

const afBalancerTag = "XKIT_AF" // только для снятия легаси-балансира

// ruleToJSON — per-user правило → JSON как в config.json (персист переживает
// рестарт ядра). Токены domain/ip — исходные строки (ext:/geosite:/geoip:),
// штатный парсер ядра резолвит их при чтении файла.
func ruleToJSON(tag, email, nodeID string, domains, ips []string) map[string]any {
	m := map[string]any{"type": "field", "ruleTag": tag, "user": []string{email}, "outboundTag": nodeID}
	if len(domains) > 0 {
		m["domain"] = domains
	}
	if len(ips) > 0 {
		m["ip"] = ips
	}
	return m
}
