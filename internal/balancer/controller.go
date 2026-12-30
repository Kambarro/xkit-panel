// Package balancer — control loop: панель сама управляет Xray routing через gRPC.
// Тикер: health-пробы нод → failover при отвале → re-evaluate assignment → push rules.
// Enforce: expiry/quota → RemoveUser. Всё горячо, без рестарта Xray, чужие сессии не рвутся.
package balancer

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/logx"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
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

	pathProbe   func(context.Context, store.Node) ProbeObservation // protected by mu
	probing     atomic.Bool                                        // skip overlapping full rounds, including failover
	mu          sync.Mutex
	loads       map[string]NodeLoad
	oneWay      map[string]uint8              // passive traffic evidence; never a failure by itself
	retryRoutes bool                          // owned by the single health round
	checkedDown map[string]bool               // persisted outages need an initial placement pass
	samples     map[string]uint64             // successful quality measurements (under mu)
	ranking     map[[2]string]rankObservation // observation from previous tick (under LockRules)
	noTargets   bool                          // rules omitted because no eligible node existed on last tick
	budgetGuard bool                          // last published outage policy, protected by LockRules
	budgetEpoch uint64
	budgetSent  bool
	lastFull    map[string]bool // capacity crossings between reevaluations (under LockRules)
	stopCh      chan struct{}
	wg          sync.WaitGroup
	cancel      context.CancelFunc

	timers          [3]*time.Ticker // protected by mu; a running loop owns its ticker
	ProbeInterval   time.Duration   // health-пробы (default 15s)
	ReevalInterval  time.Duration   // re-evaluate assignment (default 30s)
	EnforceInterval time.Duration   // expiry/quota (default 60s)
	InboundTag      string          // inbound мастера для TestRoute (vless-reality)
	// Standalone hook must verify the whole AWG path, not a local SOCKS greeting.
	ProbeAWG func(ctx context.Context, nodeID string) (bool, float64)
	// RevokeAWGFlows cancels managed AWG streams on account expiry or quota.
	RevokeAWGFlows func(email string)

	// NotifyClient — отправка уведомления клиенту в TG (P0 #3). Задаётся из main.go
	// (botMgr.SendText). nil = уведомления выключены (бот не настроен).
	NotifyClient func(ctx context.Context, chatID int64, text string) error
	// NotifyAdmin — уведомление админу о нодах. Задаётся из main.go.
	NotifyAdmin func(ctx context.Context, text string) error

	// дедуп уведомлений (IP-лимит P1 #11 и пр.)
	notifyMu     sync.Mutex
	lastNotify   map[string]time.Time
	overCapacity map[string]*capacityEpisode // under LockRules
}

func NewController(s *store.Store, x *xray.Client) *Controller {
	return &Controller{
		store: s, xray: x, bal: New(s, x),
		loads: make(map[string]NodeLoad), samples: make(map[string]uint64),
		stopCh:          make(chan struct{}),
		ProbeInterval:   15 * time.Second,
		ReevalInterval:  30 * time.Second,
		EnforceInterval: 60 * time.Second,
		InboundTag:      "vless-reality",
	}
}

// ReloadBalancerSettings leaves a working policy untouched on read failure.
func (c *Controller) ReloadBalancerSettings() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bs, err := c.store.BalancerSettingsChecked(); err == nil {
		c.setPolicyLocked(bs)
	}
}

// ApplyBalancerSettings resets only changed timers. Existing callbacks finish
// normally, without spawning overlapping jobs or interrupting routing.
func (c *Controller) ApplyBalancerSettings(bs store.BalancerSettings) {
	if bs.Validate() != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setPolicyLocked(bs)
}
func (c *Controller) setPolicyLocked(bs store.BalancerSettings) {
	c.bal.ApplySettings(bs)
	intervals := [3]*time.Duration{&c.ProbeInterval, &c.ReevalInterval, &c.EnforceInterval}
	for i, sec := range []int{bs.ProbeSec, bs.ReevalSec, bs.EnforceSec} {
		d := time.Duration(sec) * time.Second
		if *intervals[i] != d && c.timers[i] != nil {
			c.timers[i].Reset(d)
		}
		*intervals[i] = d
	}
}
func (c *Controller) Start(ctx context.Context) {
	StripLegacyCountryRules()
	if err := c.store.StartCascadeHistory(time.Now().Unix()); err != nil {
		logf("не удалось установить границу истории проверок: %v", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.cancel = cancel
	c.mu.Unlock()
	bs := c.startLoops(ctx, [3]func(context.Context){c.monitorCascades, c.reevaluate, c.enforce})
	c.wg.Go(func() { c.syncAllRules(ctx) })
	logf("balancer controller запущен: probe=%ds reeval=%ds enforce=%ds", bs.ProbeSec, bs.ReevalSec, bs.EnforceSec)
}
func (c *Controller) startLoops(ctx context.Context, jobs [3]func(context.Context)) store.BalancerSettings {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Serialize the initial read with live updates: a stale startup snapshot
	// must never replace a policy that was already applied by the API.
	bs := store.DefaultBalancerSettings()
	if c.store != nil {
		bs = c.store.BalancerSettings()
	}
	c.setPolicyLocked(bs)
	for i, d := range []time.Duration{c.ProbeInterval, c.ReevalInterval, c.EnforceInterval} {
		t := time.NewTicker(d)
		c.timers[i] = t
		c.wg.Go(func() {
			defer func() { c.mu.Lock(); defer c.mu.Unlock(); t.Stop(); c.timers[i] = nil }()
			for {
				select {
				case <-c.stopCh:
					return
				case <-ctx.Done():
					return
				case <-t.C:
					jobs[i](ctx)
				}
			}
		})
	}
	return bs
}
func (c *Controller) Stop() {
	close(c.stopCh)
	c.mu.Lock()
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.wg.Wait()
}

// Confirm an isolated failure a little sooner when a reserve really worked.
// A cluster-wide loss (including a provider outage) retains the ordinary cadence.
// The two confirmation slots never resample healthy nodes or overlap a tick.
func (c *Controller) monitorCascades(ctx context.Context) { c.runProbes(ctx, 2) }

// A manual single round does not schedule background confirmations.
func (c *Controller) probeAllNodes(ctx context.Context) { c.runProbes(ctx, 0) }
func (c *Controller) runProbes(ctx context.Context, confirmations int) {
	if ctx.Err() != nil || !c.probing.CompareAndSwap(false, true) {
		return
	}
	defer c.probing.Store(false)
	c.mu.Lock()
	next := time.Now().Add(c.ProbeInterval)
	c.mu.Unlock()
	round := &cascadeRound{notify: confirmations > 0}
	c.probeRound(ctx, round)
	for i := 0; i < confirmations && round.reserve && len(round.retry) > 0 && time.Until(next) > time.Second; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		c.probeRound(ctx, round)
	}
}

type cascadeRound struct {
	retry   map[string]bool
	reserve bool
	notify  bool // manual rounds journal the observation without messaging the operator
}

// Only authenticated end-to-end results participate in placement.
func (c *Controller) probeRound(ctx context.Context, round *cascadeRound) {
	nodes, err := c.store.AllNodesFullContext(ctx)
	if err != nil {
		round.retry = nil
		return
	}
	only := round.retry
	if only == nil {
		c.bal.pruneRuns(nodes)
	}
	round.retry = make(map[string]bool)
	c.mu.Lock()
	loads := copyLoads(c.loads)
	oneWay := maps.Clone(c.oneWay)
	c.mu.Unlock()

	failed := map[string]bool{}
	for _, n := range nodes {
		if n.Enabled && store.RouteUnavailable(n.Health) {
			failed[n.ID] = !c.bal.dnsSticky(n)
		}
	}
	reconcile := c.retryRoutes
	newReserve := false
	nodes = slices.DeleteFunc(nodes, func(n store.Node) bool {
		return !n.Enabled || n.Health == "provisioning" || n.Billing.Limited() || only != nil && (!only[n.ID] || n.Health != "degraded")
	})

	bs, err := c.store.BalancerSettingsChecked()
	if err != nil {
		logf("probe settings: %v", err)
		return
	}
	// The API resolves the live peer itself. A stand-alone controller using
	// only the AWG hook needs IDs, never the peers' private keys.
	var awgNodes map[string]bool
	c.mu.Lock()
	standalone := c.pathProbe == nil && c.ProbeAWG != nil
	c.mu.Unlock()
	if standalone {
		rows, e := c.store.DB().QueryContext(ctx, `SELECT node_id FROM awg_cascades WHERE enabled=1`)
		if e != nil {
			return
		}
		awgNodes = map[string]bool{}
		for rows.Next() {
			var id string
			if rows.Scan(&id) != nil {
				rows.Close()
				return
			}
			awgNodes[id] = true
		}
		rows.Close()
		if rows.Err() != nil {
			return
		}
	}
	var dns dnsRound
	dns.partial = only != nil
	for result := range c.probeResults(ctx, nodes, awgNodes, bs.ProbeTimeoutSec) {
		if ctx.Err() != nil {
			// Wait for cancelled workers to reset their own recovery runs.
			continue
		}
		n := result.node
		stalled := oneWay[n.ID] >= 3 && loads[n.ID].Clients > 0
		state, err := c.bal.recordProbe(ctx, &result, stalled, time.Duration(3*bs.ProbeSec+bs.ProbeTimeoutSec)*time.Second)
		if err != nil {
			logf("probe %s: результат не сохранён", n.ID)
			dns.partial = true
			continue
		}
		dns.observe(state, result)
		// Even an inconclusive DNS round may revoke eligibility. Reconcile
		// the guard before returning, without writing any quality samples.
		if store.RouteUnavailable(state) {
			current := n
			current.Health = state
			failed[n.ID] = !c.bal.dnsSticky(current)
		} else {
			delete(failed, n.ID)
		}
		if !result.known {
			continue
		}
		ok, latencyMs := result.ok, result.latency
		if state == "alive" && ok {
			round.reserve = true
			newReserve = newReserve || n.Health != "alive"
		}
		if state == "degraded" && !ok {
			round.retry[n.ID] = true
		}
		if stalled && ok {
			// A successful independent connection does not clear a stalled live path.
			if n.Health == "alive" {
				_ = c.store.AddEvent("cascade_degraded", "warn", fmt.Sprintf("Нода %s: нет ответного трафика рабочих сессий", n.ID), "{}")
			}
			_ = c.store.SetNodeQuality(n.ID, 0, n.UptimePct, 0)
			continue
		}
		// запишем сэмпл качества ноды (история) + текущие метрики
		loadPct := 0.0
		clients := 0
		if l, has := loads[n.ID]; has {
			loadPct = l.Load * 100
			clients = l.Clients
		}
		// A history write failure must not invent a zero score or suppress failover.
		sample := store.NodeSample{Ts: time.Now().Unix(), NodeID: n.ID, OK: ok, LatencyMs: latencyMs, LoadPct: loadPct, Clients: clients}
		uptime, err := c.store.RecordNodeUptime(sample, bs.QualityWindowHours)
		if err == nil {
			err = c.store.SetNodeQuality(n.ID, latencyMs, uptime, nodeQualityScore(state == "alive", latencyMs, uptime, loadPct))
		}
		if err != nil {
			logf("node quality %s: %v", n.ID, err)
		} else {
			c.mu.Lock()
			c.samples[n.ID]++
			c.mu.Unlock()
		}

	}
	if ctx.Err() == nil {
		c.reportDNS(ctx, dns, round.notify, bs.NotifyCooldownMin)
	}
	// A guarded client can still be stranded when only the reserve recovers.
	if reconcile || !maps.Equal(c.checkedDown, failed) || len(failed) != 0 && newReserve {
		wasPending := c.retryRoutes
		c.retryRoutes = true
		if ctx.Err() != nil {
			return
		}
		// Read back runtime even if the on-disk snapshot was already up to date.
		apply, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		moved, err := c.bal.failoverNodes(apply, failed, loads)
		if err == nil {
			err = c.confirmCascadeRoutes(apply)
		}
		if err != nil {
			if !wasPending {
				_ = c.store.AddEvent("failover_error", "error", "Не удалось подтвердить маршруты Xray. Проверка повторится.", "{}")
			}
			logf("failover: %v", err)
			return
		}
		c.retryRoutes = false
		c.checkedDown = failed
		if moved > 0 {
			_ = c.store.AddEvent("failover", "warn", fmt.Sprintf("перенесено клиентов: %d", moved), "{}")
		}
	}
}

func (c *Controller) confirmCascadeRoutes(ctx context.Context) error {
	missing, err := c.RulesMissingChecked(ctx)
	if err != nil || !missing {
		return err
	}
	if err = c.SyncRulesChecked(ctx); err != nil {
		return err
	}
	if missing, err = c.RulesMissingChecked(ctx); err != nil {
		return err
	}
	if missing {
		return fmt.Errorf("routing: изменения маршрутов не подтверждены")
	}
	return nil
}

// Reevaluate from one checked snapshot; a second fresh online sample can veto a move.
func (c *Controller) reevaluate(ctx context.Context) {
	if err := c.ReconcileBilling(ctx); err != nil {
		logf("reevaluate: %v", err)
		_ = c.store.AddEvent("routing", "error", err.Error(), "{}")
	}
}

// ReconcileBilling also runs on a provider threshold transition, without
// waiting for the next periodic reevaluation. Never notify under LockRules.
func (c *Controller) ReconcileBilling(ctx context.Context) error {
	if c.xray == nil {
		return fmt.Errorf("routing: Xray недоступен")
	}
	c.xray.LockRules()
	alerts, err := c.reevaluateLocked(ctx)
	c.xray.UnlockRules()
	if err == nil {
		c.notifyBudgetGuard(ctx)
	}
	for _, a := range alerts {
		c.notifyCapacity(ctx, a)
	}
	return err
}

type rankObservation struct {
	sample uint64
	score  float64
	count  int
	policy [3]int
}

func (c *Controller) reevaluateLocked(ctx context.Context) ([]capacityNotice, error) {
	in, err := c.bal.routingInputs(ctx)
	if err != nil {
		return nil, err
	}
	if in.budgetBlocked() {
		// Point assignments can supersede the last tick, and a failed sync
		// can leave only the file updated. Require Xray to acknowledge the deny.
		return nil, c.publishRoutingInputs(ctx, in, false)
	}
	bs := in.policy
	online, _ := ReadOnline(ctx, c.xray)
	c.mu.Lock()
	last := copyLoads(c.loads)
	samples := maps.Clone(c.samples)
	c.mu.Unlock()
	var p *placement
	var measured map[string]NodeLoad
	var next map[[2]string]rankObservation
	promote := func(cur, best *store.Node) bool {
		if c.lastFull[best.ID] && p.loads[best.ID].Load < bs.LoadThreshold {
			return true
		}
		if best.QualityScore-cur.QualityScore < float64(bs.QualityGap) {
			return false
		}
		key := [2]string{cur.ID, best.ID}
		prev, seen := c.ranking[key]
		obs := rankObservation{sample: samples[best.ID], score: best.QualityScore, count: 1, policy: [3]int{bs.QualityGap, bs.QualityConfirmations, bs.QualityWindowHours}}
		if seen && prev.policy == obs.policy {
			obs.count = prev.count
			if prev.sample != obs.sample || prev.score != obs.score {
				obs.count = min(bs.QualityConfirmations, obs.count+1)
			}
		}
		if online != nil {
			next[key] = obs
		}
		return obs.count >= bs.QualityConfirmations
	}
	// Eligibility can change routing even when the sticky row itself stays unchanged.
	noTargets := len(in.assignments) > 0 && pick(in.nodes, "", nil, bs, false) == nil
	blocked := in.budgetBlocked()
	frozen := make(map[string]bool)
	_, err = c.bal.applyFresh(ctx, in, online, func(fresh map[string]bool) []store.Assignment {
		online = fresh
		p = newPlacement(in, online, last)
		measured = copyLoads(p.loads)
		next = map[[2]string]rankObservation{}
		if online == nil {
			for _, cl := range in.clients {
				frozen[cl.Email] = true
			}
		} else {
			maps.Copy(frozen, online)
		}
		return p.plan(nil, frozen, promote)
	}, in.recovering || noTargets != c.noTargets || blocked != c.budgetGuard)
	if err == nil {
		c.noTargets = noTargets
		c.setBudgetGuard(blocked)
	}
	if online != nil {
		c.mu.Lock()
		c.loads = measured
		c.mu.Unlock()
		c.lastFull = map[string]bool{}
		for id, l := range measured {
			c.lastFull[id] = l.Load >= bs.LoadThreshold
		}
	} else {
		clear(next)
		c.lastFull = nil
	}
	c.ranking = next
	if online == nil {
		return nil, err
	}
	return c.capacityAlertsLocked(in, measured), err
}

// A failed online or SQL read must never publish an empty/free pool.
func (c *Controller) refreshLoads(ctx context.Context) (map[string]bool, error) {
	online, err := ReadOnline(ctx, c.xray)
	if err != nil {
		return nil, err
	}
	loads, err := OnlineLoads(c.store, online)
	if err != nil {
		return online, err
	}
	c.mu.Lock()
	c.loads = loads
	c.mu.Unlock()
	return online, nil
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
		c.disableClient(ctx, cl, now)
	}
	// quota: used >= quota (quota>0)
	rows, err := c.store.DB().Query(`SELECT email,uuid,sub_id FROM clients WHERE enabled=1 AND quota_bytes>0 AND used_bytes>=quota_bytes`)
	if err == nil {
		var overQuota []store.Client
		for rows.Next() {
			var cl store.Client
			if err := rows.Scan(&cl.Email, &cl.UUID, &cl.SubID); err != nil || cl.Email == "" {
				continue // E-3: битая строка не должна отключать пустой email
			}
			overQuota = append(overQuota, cl)
		}
		_ = rows.Close() // Release the single SQLite connection before updating it.
		for _, cl := range overQuota {
			c.disableClient(ctx, cl, 0)
		}
	}
	// проактивные уведомления клиентам (P0 #3): истечение/квота — retention.
	c.processNotifications(ctx, now)
	// Аренда — только напоминание, не отключение.
	c.processNodeExpiryNotifications(ctx, now)
	if c.NotifyAdmin != nil {
		c.notifyMasterFailures(ctx, now)
	}
	// трафик-бюджет нод (P1 #5): дельта outbound stats + сброс периода + алерт 90%.
	c.collectNodeTraffic(ctx, now)
	// retention почасовых бакетов трафика (~90 дней); lifetime не трогаем
	if err := c.store.PruneTrafficHourly(now - 90*secPerDay); err != nil {
		logf("enforce: prune traffic_hourly: %v", err)
	}
}

// processRenewals — автопродление клиентов (P0 #2). Вызывается в enforce ДО проверки истечения.
// УРОК (panels-research): режимы daily/weekly/monthly/days, month-end clamp, сброс трафика опц.
// В выборке только включённые клиенты. Не активировать отключённого после выборки.
func (c *Controller) processRenewals(ctx context.Context, now int64) {
	due, err := c.store.ClientsDueForRenewal(now)
	if err != nil || len(due) == 0 {
		return
	}
	for _, d := range due {
		unlock, err := c.store.LockClientAccess(ctx, d.Email)
		if err != nil {
			return
		}
		sample := func(email string) (int64, int64, bool) { return c.xray.QuotaBaseline(ctx, email) }
		newExpiry, resetAt, err := c.store.ApplyDueRenewalWithReceipt(d, now, sample)
		if err == store.ErrRenewalChanged {
			// Retry once under the client lock, before enforce checks expiry and quota.
			var fresh store.RenewalDue
			fresh, err = c.store.RefreshDueRenewal(d, now)
			if err == nil {
				d = fresh
				newExpiry, resetAt, err = c.store.ApplyDueRenewalWithReceipt(d, now, sample)
			}
		}
		unlock()
		if err == store.ErrRenewalChanged {
			continue
		}
		if err != nil {
			logf("autorenew %s: %v", d.Email, err)
			continue
		}

		date := func(ts int64) string { return time.Unix(ts, 0).Format("02.01.2006") }
		var actions []string
		if newExpiry != d.Expiry {
			actions = append(actions, "доступ автопродлён с "+date(d.Expiry)+" до "+date(newExpiry))
		}
		if resetAt != 0 {
			actions = append(actions, "сброшен трафик (дата по расписанию: "+date(resetAt)+")")
		}
		if len(actions) == 0 {
			continue
		}
		message := fmt.Sprintf("клиент %s (%s): %s", d.Email, d.Renew.Mode, strings.Join(actions, ", "))
		c.store.AddEvent("autorenew", "ok", message, fmt.Sprintf(`{"email":%q}`, d.Email))
		logf("autorenew: %s", message)
	}
}

// disableNode — отключает ноду (аренда истекла/ручная) + failover клиентов на живые ноды.
// collectTraffic — тянет реальный трафик клиентов из Xray StatsService и обновляет
// used_bytes в SQLite. Xray счётчики кумулятивные (user>>>email>>>traffic>>>uplink/downlink).
// reset=false: Store учитывает lifetime и текущую квоту независимо.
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
	if len(clients) == 0 {
		return
	}
	values, batchErr := c.xray.UserTrafficCounters(ctx)
	read := func(name string, requirePresent bool) (int64, bool) {
		if batchErr == nil {
			// Legacy absolute accounting treats missing counters as zero. After a
			// reset, only an explicit zero may move the period cursor back to zero.
			value, found := values[name]
			return value, found || !requirePresent
		}
		// Например, пакет превысил лимит gRPC: остальные счётчики всё ещё доступны.
		return c.xray.FreshCounter(ctx, name, requirePresent)
	}
	for _, cl := range clients {
		prefix := "user>>>" + cl.Email + ">>>traffic>>>"
		curUp, haveUp := read(prefix+"uplink", cl.HasQuotaPeriod())
		curDown, haveDown := read(prefix+"downlink", cl.HasQuotaPeriod())
		if err := c.store.ApplyClientTraffic(cl, curUp, curDown, haveUp, haveDown); err != nil {
			logf("collectTraffic: apply %s: %v", cl.Email, err)
		}
	}
}

// A positive cutoff checks expiry; zero checks quota. Claim the transition
// before any live revocation. A renewed or replaced client must not lose access.
func (c *Controller) disableClient(ctx context.Context, cl store.Client, cutoff int64) {
	email := cl.Email
	unlock, err := c.store.LockClientAccess(ctx, email)
	if err != nil {
		return
	}
	defer unlock()
	reason := "превышена квота"
	if cutoff > 0 {
		reason = "истёк срок"
	}
	res, err := c.store.DB().ExecContext(ctx, `UPDATE clients SET enabled=0, updated_at=unixepoch()
		WHERE enabled=1 AND email=? AND uuid=? AND sub_id=? AND
		((?>0 AND expiry>0 AND expiry<?) OR (?=0 AND quota_bytes>0 AND used_bytes>=quota_bytes))`,
		email, cl.UUID, cl.SubID, cutoff, cutoff, cutoff)
	if err != nil {
		logf("disableClient %s: %v", email, err)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return
	}
	// RemoveUser из inbound мастера (горячо, AlterInbound)
	if c.xray != nil {
		if err := c.xray.RemoveUser(ctx, c.InboundTag, email); err != nil {
			logf("enforce RemoveUser %s: %v", email, err)
		}
	}
	// BUG-04 fix: удалить ВСЕ assignment клиента + пересобрать правила (не мёртвый GetAssignment(email,""))
	if c.RevokeAWGFlows != nil {
		c.RevokeAWGFlows(email)
	}
	c.store.ExecLogged(`DELETE FROM assignments WHERE email=?`, email)
	c.syncAllRules(ctx)
	c.store.AddEvent("expiry", "warn", fmt.Sprintf("клиент %s отключён: %s", email, reason), fmt.Sprintf(`{"email":%q}`, email))
	logf("enforce: %s отключён (%s)", email, reason)
	// Leave a retryable receipt only for a real transition. Send outside the access lock.
	if c.NotifyClient != nil {
		c.store.ExecLogged(`INSERT OR REPLACE INTO client_notifications(email,kind,ref,sent_at)
			SELECT email,'disable_pending','',updated_at FROM clients
			WHERE email=? AND uuid=? AND sub_id=? AND enabled=0 AND tg_chat_id>0`, email, cl.UUID, cl.SubID)
	}
}

// SyncRules — публичная пересборка routing rules (после рестарта xray / restore inbound).
// УРОК (QA): reevaluate пропускает sticky-клиентов (changed=false) → после рестарта xray
// rules пусты, клиенты идут DIRECT. RestoreInbounds обязан позвать SyncRules.
// RulesMissing — reconcile-lite: в живом xray нет per-user правил, хотя назначения есть.
// Ловит катастрофический дрейф «после рестарта ядра все ушли в catch-all».
// false также означает «проверка не удалась»; это НЕ подтверждение здоровья routing.
func (c *Controller) RulesMissing(ctx context.Context) bool {
	missing, _ := c.RulesMissingChecked(ctx)
	return missing
}

// RulesMissingChecked отличает отсутствие дрейфа от неудачной проверки.
func (c *Controller) RulesMissingChecked(ctx context.Context) (bool, error) {
	if c == nil || c.xray == nil || c.store == nil {
		return false, fmt.Errorf("routing: проверка недоступна")
	}
	c.xray.LockRules()
	defer c.xray.UnlockRules()
	in, err := c.bal.routingInputs(ctx)
	if err != nil {
		return false, err
	}
	expected, raw, err := in.userRules(nil)
	if err != nil {
		return false, err
	}
	expected = c.xray.ExpectedPathRules(expected)
	live, err := c.xray.ListRules(ctx)
	if err != nil {
		return false, err
	}
	wanted := make(map[string]string, len(expected))
	for _, r := range expected {
		wanted[r.GetRuleTag()] = r.GetTag()
	}
	guarded := hasRoutingGuard(expected)
	for _, r := range directPolicy(in.mode, in.hasNodes, in.datFile, in.always, false) {
		tag := r["ruleTag"].(string)
		if policyRank(tag) == -1 || guarded {
			wanted[tag] = r["outboundTag"].(string)
		}
	}
	// Check both directions: an empty plan must also retire stale assignments.
	seen := make(map[string]bool, len(live))
	lastRank, lastGuard := -1, -2
	for _, r := range live {
		tag := r.GetRuleTag()
		if !isUserRuleTag(tag) && !isManagedRuleTag(tag) && !isManagedAWGRule(tag) {
			if guarded && r.GetTag() == "direct" && len(wanted) != 0 {
				return true, nil
			}
			continue
		}
		rank := policyRank(tag)
		if !isManagedAWGRule(tag) {
			rank += 7
		}
		if isRoutingGuard(strings.TrimPrefix(tag, xray.ManagedAWGRulePrefix)) {
			lastGuard = rank
		} else if lastGuard == rank {
			return true, nil // a fallback must never precede a valid sticky rule
		}
		if seen[tag] || rank < lastRank {
			return true, nil
		}
		seen[tag] = true
		lastRank = rank
		if target, ok := wanted[tag]; ok {
			if r.GetTag() != target {
				return true, nil
			}
			delete(wanted, tag)
		} else if isUserRuleTag(tag) || isManagedAWGRule(tag) || isRoutingGuard(tag) || policyRank(tag) == -1 {
			return true, nil
		}
	}
	if len(wanted) != 0 {
		return true, nil
	}
	if guarded {
		// Resolve overlaps against the desired policy, not stale conditions on disk.
		data, err := os.ReadFile(masterConfigPath)
		if err != nil {
			return false, err
		}
		data, err = renderRoutingConfig(data, in.mode, in.hasNodes, in.datFile, in.always, raw)
		if err != nil {
			return false, err
		}
		plan, err := parseRoutingSnapshot(data)
		if err != nil {
			return false, err
		}
		expected = c.xray.ExpectedPathRules(plan.Rule)
	}
	return baseRouteDrift(ctx, c.xray, c.InboundTag, expected)
}

// SetPathOutbound changes only live rule targets. Keep the same lock order as applyBatch.
func (c *Controller) SetPathOutbound(ctx context.Context, nodeID string, outbound map[string]any) error {
	return c.setPathOutbound(ctx, nodeID, outbound, false)
}

// SetProbePathOutbound keeps manual changes and rollback independent of the short probe budget.
func (c *Controller) SetProbePathOutbound(ctx context.Context, nodeID string, outbound map[string]any) error {
	return c.setPathOutbound(ctx, nodeID, outbound, true)
}

func (c *Controller) setPathOutbound(ctx context.Context, nodeID string, outbound map[string]any, probe bool) error {
	if c == nil || c.xray == nil {
		if outbound == nil {
			return nil
		}
		return fmt.Errorf("routing: Xray недоступен")
	}
	if !probe {
		c.xray.LockRules()
	} else if !c.xray.LockProbeRules(ctx) {
		return xray.ErrRulesBusy
	}
	defer c.xray.UnlockRules()
	if outbound == nil && !c.xray.HasPath(nodeID) {
		return nil
	}
	if !probe {
		masterConfigMu.Lock()
	} else if !LockProbeConfig(ctx) {
		return xray.ErrRulesBusy
	}
	defer masterConfigMu.Unlock()
	snapshot, err := readRoutingSnapshot()
	if err != nil {
		return err
	}
	snapshot.Rule = MergeSurveyRules(snapshot.Rule)
	return c.xray.SwitchPath(ctx, nodeID, outbound, snapshot)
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
	if err := c.RestoreRulesChecked(ctx); err != nil {
		_ = c.store.AddEvent("routing", "error", err.Error(), "{}")
		logf("syncAllRules: %v", err)
	}
}

// RestoreRulesChecked allows hot recovery of an existing listener while DNS
// owns the file. It is not a persistence receipt for a configuration change.
func (c *Controller) RestoreRulesChecked(ctx context.Context) error {
	_, err := c.syncRulesChecked(ctx, true)
	return err
}

// SyncRulesChecked confirms both disk and runtime routing before a managed inbound is admitted.
func (c *Controller) SyncRulesChecked(ctx context.Context) error {
	_, err := c.syncRulesChecked(ctx, false)
	return err
}

// SyncAdsBlockChecked confirms the requested preset against the published inputs, not a later DB read.
func (c *Controller) SyncAdsBlockChecked(ctx context.Context, email string, level int) (bool, error) {
	in, err := c.syncRulesChecked(ctx, false)
	if err != nil {
		return false, err
	}
	if published, ok := in.levels[email]; !ok || published != level {
		return false, nil
	}
	for _, cl := range in.clients {
		if cl.Email == email {
			return cl.Enabled, nil
		}
	}
	return false, nil
}

func (c *Controller) syncRulesChecked(ctx context.Context, restore bool) (*routingInputs, error) {
	if c == nil || c.xray == nil {
		return nil, fmt.Errorf("routing: Xray недоступен")
	}
	c.xray.LockRules()
	in, err := c.bal.routingInputs(ctx)
	if err == nil {
		err = c.publishRoutingInputs(ctx, in, restore)
	}
	c.xray.UnlockRules()
	if err != nil {
		return nil, err
	}
	c.notifyBudgetGuard(ctx)
	return in, nil
}

func (c *Controller) publishRoutingInputs(ctx context.Context, in *routingInputs, restore bool) error {
	c.bal.checkGuard = true
	userPB, userJSON, err := in.userRules(nil)
	if err != nil {
		return err
	}
	// Same checked inputs/selection as Assign and RulesMissing.
	var snapshot *router.Config
	err = c.applyRoutingRules(in.mode, in.hasNodes, in.datFile, in.always, nil, userJSON)
	if frozen, ok := err.(*frozenRouting); restore && ok {
		// After rollback/startup enforce current denies even while the evidence
		// on disk is frozen. A checked save must never report this as persisted.
		snapshot, err = parseRoutingSnapshot(frozen.config)
	} else if err == nil {
		snapshot, err = c.routingSnapshot()
	} else {
		return err
	}
	if err != nil {
		return fmt.Errorf("снапшот routing недоступен, live-набор сохранён: %w", err)
	}
	newRules := MergeSurveyRules(snapshot.Rule)
	if err := c.xray.ReplaceRules(ctx, newRules, snapshot.BalancingRule); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		logf("syncAllRules: %v (пробую reconnect)", err)
		if rerr := c.xray.Reconnect(); rerr != nil {
			return fmt.Errorf("%w; reconnect: %v", err, rerr)
		}
		if err := c.xray.ReplaceRules(ctx, newRules, snapshot.BalancingRule); err != nil {
			return err
		}
	}
	if err := confirmPublication(ctx, c.xray, snapshot, newRules, c.InboundTag, hasRoutingGuard(userPB)); err != nil {
		return err
	}
	c.bal.checkGuard = hasRoutingGuard(userPB)
	c.setBudgetGuard(in.budgetBlocked())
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

// LockProbeConfig bounds background reads without changing the write protocol.
func LockProbeConfig(ctx context.Context) bool { return util.LockProbe(ctx, &masterConfigMu) }

// WriteConfigAtomic — ЕДИНСТВЕННАЯ атомарная запись config.json мастера
// (temp в том же каталоге → fsync → rename). Экспортирована, чтобы пакет api
// (rewriteMasterOutbound, ensureMasterIPv4DNS, masking, откат транспорта) не
// держал вторую копию того же кода: одна логика — одна точка.
func WriteConfigAtomic(cfgPath string, data []byte) error {
	if err := MasterConfigFence(cfgPath, nil); err != nil {
		return err
	}
	return util.WriteFileAtomic(cfgPath, data, 0644)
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
	return parseRoutingSnapshot(data)
}

func parseRoutingSnapshot(data []byte) (*router.Config, error) {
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
	if c.xray == nil {
		return c.bal.Assign(ctx, email, country, nil)
	}
	c.xray.LockRules()
	defer c.xray.UnlockRules()
	online, err := c.refreshLoads(ctx)
	if online != nil && err != nil {
		return nil, err
	}
	c.mu.Lock()
	loads := copyLoads(c.loads)
	c.mu.Unlock()
	a, err := c.bal.assignLocked(ctx, email, country, loads, online)
	if err != nil {
		return nil, c.bal.protectUnassigned(ctx, err)
	}
	if a != nil {
		c.noTargets = false
		c.setBudgetGuard(false)
	}
	return a, err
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

func copyLoads(m map[string]NodeLoad) map[string]NodeLoad {
	out := make(map[string]NodeLoad, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// managedRuleTags — префиксы ruleTag, которыми владеет ensure-механика режимов.
func isManagedRuleTag(tag string) bool {
	return strings.HasPrefix(tag, "ru-") || strings.HasPrefix(tag, "af-") || strings.HasPrefix(tag, "always-") || isRoutingGuard(tag)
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
	out, err := renderRoutingConfig(data, mode, hasNodes, datFile, ar, userRules)
	if err != nil {
		return err
	}
	if string(out) != strings.TrimSuffix(string(data), "\n") {
		if err := MasterConfigFence(cfgPath, c.store); err != nil {
			// A restart still needs hot rules, never a formatting-only rename.
			if sameRouting(data, out) {
				return nil
			}
			return &frozenRouting{config: out}
		}
		return WriteConfigAtomic(cfgPath, out)
	}
	return nil
}

func renderRoutingConfig(data []byte, mode string, hasNodes bool, datFile string, ar routing.AlwaysRules, userRules []any) ([]byte, error) {
	var cfg map[string]any
	if uerr := json.Unmarshal(data, &cfg); uerr != nil {
		return nil, fmt.Errorf("parse routing config: %w", uerr)
	}
	r, _ := cfg["routing"].(map[string]any)
	if r == nil {
		return nil, fmt.Errorf("master config без routing-секции")
	}
	rules, _ := r["rules"].([]any)
	// Keep targeted foreign denies ahead of managed exceptions, never a fallback.
	var kept, priority []any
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
		if rm["outboundTag"] == "blackhole" {
			raw, err := json.Marshal(map[string]any{"rules": []any{rl}})
			if err != nil {
				return nil, err
			}
			parsed, err := xray.ParseRoutingConfig(string(raw))
			if err != nil {
				return nil, err
			}
			if len(parsed.Rule) == 1 && !isCatchAllRule(parsed.Rule[0]) {
				priority = append(priority, rl)
				continue
			}
		}
		if tag == "api" && rm["outboundTag"] == "api" {
			priority = append(priority, rl)
			continue
		}
		kept = append(kept, rl)
	}

	// Both regular routing and managed AWG use the same direct policy.
	var managed []any
	for _, rule := range directPolicy(mode, hasNodes, datFile, ar, false) {
		managed = append(managed, rule)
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
		managed = append(managed, map[string]any{"type": "field", "ruleTag": "af-private", "outboundTag": "direct", "ip": []string{"geoip:private"}})
	}
	orderPolicy(managed)
	newRules := make([]any, 0, len(kept)+len(priority)+len(managed)+len(awgPolicy))
	newRules = append(newRules, priority...)
	newRules = append(newRules, awgPolicy...)
	newRules = append(newRules, managed...)
	newRules = append(newRules, kept...)
	r["rules"] = newRules
	if len(managed) > 0 {
		r["domainStrategy"] = "IPIfNonMatch"
	} else {
		r["domainStrategy"] = "AsIs"
	}
	// XKIT_AF больше не создаётся; легаси-балансир из прежних версий убираем.
	stripAFBalancerIn(r)
	cfg["routing"] = r
	return json.MarshalIndent(cfg, "", " ")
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
