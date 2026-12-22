// Package xray — gRPC-клиент к живому Xray-core (control plane балансировщика).
// Использует готовые сгенерированные клиенты из библиотеки xray-core:
// RoutingService (AddRule/RemoveRule/ListRule/TestRoute), HandlerService (AlterInbound),
// StatsService (QueryStats/online), ObservatoryService (health/RTT).
// Всё горячо, без рестарта процесса. per-user routing: user:[email] → outboundTag.
package xray

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	router "github.com/xtls/xray-core/app/router"
	routercmd "github.com/xtls/xray-core/app/router/command"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Client — соединение с Xray gRPC API (api inbound на мастере, 127.0.0.1:PORT).
type Client struct {
	// rulesMu сериализует цикл «собрать правила → применить» и точечные мутации
	// (swap/remove/add). Без него два syncAllRules могут примениться в обратном
	// порядке и стереть только что добавленное per-user правило.
	rulesMu     sync.Mutex
	pendingPath pathHandler            // unconfirmed rollback; reconcile before another switch
	paths       map[string]pathHandler // logical -> physical, guarded by rulesMu
	draining    []pathHandler          // oldest first, guarded by rulesMu

	// Loopback SOCKS traffic may be invisible to Xray's per-IP OnlineMap.
	flowMu       sync.Mutex
	managedFlows map[string]int

	mu      sync.RWMutex // защищает conn/Routing/Handler/Stats при Reconnect (C-1: data race)
	conn    *grpc.ClientConn
	Routing routercmd.RoutingServiceClient
	Handler proxycmd.HandlerServiceClient
	Stats   statscmd.StatsServiceClient
	addr    string

	// Bulk traffic counters may share a short-lived snapshot. OnlineUsers is
	// deliberately uncached because routing and health need fresh liveness.
	statsCache    []*statscmd.Stat
	statsCacheAt  time.Time
	statsCachePat string
	activityStats []*statscmd.Stat // Private RPC response or immutable broad-cache copy, never the accounting map.
	activityAt    time.Time
	statsMu       statsLock
}

// statsLock keeps legacy calls serialized while allowing the display poll to time out in the queue.
type statsLock struct {
	once sync.Once
	busy chan struct{}
}

func (m *statsLock) acquire(ctx context.Context) error {
	m.once.Do(func() { m.busy = make(chan struct{}, 1) })
	select {
	case m.busy <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *statsLock) Lock()   { _ = m.acquire(context.Background()) }
func (m *statsLock) Unlock() { <-m.busy }

// dialReady — подключение с сохранением семантики старого DialContext+WithBlock:
// grpc.NewClient ленив, поэтому явно Connect и ждём READY до дедлайна ctx.
// Нужен fail-fast при старте панели и при reconnect после рестарта xray.
func dialReady(ctx context.Context, addr string) (*grpc.ClientConn, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	conn.Connect()
	for {
		st := conn.GetState()
		if st == connectivity.Ready {
			return conn, nil
		}
		if !conn.WaitForStateChange(ctx, st) {
			_ = conn.Close()
			return nil, fmt.Errorf("ожидание READY: %w", ctx.Err())
		}
	}
}

// Dial подключается к Xray gRPC API. addr например "127.0.0.1:62789".
// Xray api inbound без TLS (локальный tunnel) → insecure. Для удалённого — TLS later.
func Dial(addr string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := dialReady(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("xray dial %s: %w", addr, err)
	}
	return &Client{
		conn:    conn,
		Routing: routercmd.NewRoutingServiceClient(conn),
		Handler: proxycmd.NewHandlerServiceClient(conn),
		Stats:   statscmd.NewStatsServiceClient(conn),
		addr:    addr,
	}, nil
}

func (c *Client) Close() error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}
func (c *Client) Addr() string { return c.addr }

// ConnBroken — соединение gRPC не в состоянии READY (рестарт xray рвёт его).
// Для health-watch внешнего рестарта: процесс мог вернуться быстрее тика.
func (c *Client) ConnBroken() bool {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	return conn == nil || conn.GetState() != connectivity.Ready
}

// Reconnect переподключается к Xray gRPC (после рестарта xray).
func (c *Client) Reconnect() error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := dialReady(ctx, c.addr)
	if err != nil {
		return fmt.Errorf("xray reconnect %s: %w", c.addr, err)
	}
	// Match QueryStats lock order: statsMu -> mu. No old snapshot may survive
	// a connection swap, or be populated by an in-flight call to the old core.
	c.statsMu.Lock()
	c.mu.Lock()
	old := c.conn
	c.conn = conn
	c.Routing = routercmd.NewRoutingServiceClient(conn)
	c.Handler = proxycmd.NewHandlerServiceClient(conn)
	c.Stats = statscmd.NewStatsServiceClient(conn)
	c.clearStatsCacheLocked()
	c.mu.Unlock()
	c.statsMu.Unlock()
	if old != nil {
		old.Close() // закрываем вне блокировки: Close может блокироваться
	}
	return nil
}

// rt/hd/st — снимки сервис-клиентов под RLock: gRPC-стабы безопасны для
// конкурентного использования, а гонка возможна только на полях при Reconnect.
func (c *Client) rt() routercmd.RoutingServiceClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Routing
}

// InboundExists — есть ли inbound с тегом в живом xray. Читает stub под RLock:
// прямой доступ к c.Handler снаружи гонялся с Reconnect (найдено -race).
func (c *Client) InboundExists(ctx context.Context, tag string) bool {
	h := c.hd()
	if h == nil {
		return false
	}
	_, err := h.GetInboundUsersCount(ctx, &proxycmd.GetInboundUserRequest{Tag: tag})
	return err == nil
}

// HasInboundAccount checks the running core. A missing or redacted account
// cannot confirm access, even if the email matches.
func (c *Client) HasInboundAccount(ctx context.Context, tag, email, uuid, protoName string) bool {
	h := c.hd()
	if h == nil || email == "" || uuid == "" {
		return false
	}
	users, err := h.GetInboundUsers(ctx, &proxycmd.GetInboundUserRequest{Tag: tag, Email: email})
	if err != nil || len(users.GetUsers()) != 1 {
		return false
	}
	u := users.GetUsers()[0]
	if u.GetEmail() != email || u.GetAccount() == nil {
		return false
	}
	account, err := u.GetAccount().GetInstance()
	if err != nil {
		return false
	}
	switch a := account.(type) {
	case *vless.Account:
		return protoName == "vless" && a.GetId() == uuid
	case *hyaccount.Account:
		return protoName == "hysteria2" && a.GetAuth() == uuid
	}
	return false
}

// HasInboundTag works also for inbounds without a dynamic user manager.
func (c *Client) HasInboundTag(ctx context.Context, tag string) (bool, error) {
	h := c.hd()
	if h == nil {
		return false, fmt.Errorf("Xray HandlerService unavailable")
	}
	resp, err := h.ListInbounds(ctx, &proxycmd.ListInboundsRequest{IsOnlyTags: true})
	if err != nil {
		return false, err
	}
	for _, inbound := range resp.GetInbounds() {
		if inbound.GetTag() == tag {
			return true, nil
		}
	}
	return false, nil
}

func (c *Client) hd() proxycmd.HandlerServiceClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Handler
}

func (c *Client) st() statscmd.StatsServiceClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Stats
}

// LockRules/UnlockRules — сериализация записи routing-правил. Держать ТОЛЬКО
// вокруг «собрать снапшот + применить», не вокруг долгих операций.
func (c *Client) LockRules()   { c.rulesMu.Lock() }
func (c *Client) UnlockRules() { c.rulesMu.Unlock() }

// CountUserRules — сколько per-user правил реально живёт в xray (через ListRule).
// Нужно для reconcile: правила живут в памяти и теряются при рестарте ядра.
func (c *Client) CountUserRules(ctx context.Context) (int, error) {
	resp, err := c.rt().ListRule(ctx, &routercmd.ListRuleRequest{})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range resp.Rules {
		tag := r.GetRuleTag()
		for _, p := range []string{"c:", "afpd:", "afpi:", "apd:", "api:", "ads:"} {
			if strings.HasPrefix(tag, p) {
				n++
				break
			}
		}
	}
	return n, nil
}

// UserRule — базовое per-user routing rule: клиент (email) → нода (outboundTag).
// Страна клиента = clients.country в БД (vlessRoute-слой удалён, один UUID).
// ruleTag — уникальный ключ для RemoveRule, формат "c:<email>:<country>".
type UserRule struct {
	RuleTag     string // c:ivan@mail.ru:de
	Email       string // идентичность клиента в Xray
	OutboundTag string // node-de-1
}

// buildRule собирает RoutingRule из UserRule.
func buildRule(r UserRule) *router.RoutingRule {
	return &router.RoutingRule{
		RuleTag:   r.RuleTag,
		UserEmail: []string{r.Email},
		TargetTag: &router.RoutingRule_Tag{Tag: r.OutboundTag},
	}
}

// AddUserRule добавляет per-user правило горячо (shouldAppend=true).
// ВНИМАНИЕ: append кладёт в КОНЕЦ — per-user rules должны быть ВЫШЕ catch-all.
// Для гарантии порядка используй ReplaceRules (shouldAppend=false) с полным набором.
func (c *Client) AddUserRule(ctx context.Context, r UserRule) error {
	cfg := &router.Config{Rule: []*router.RoutingRule{buildRule(r)}}
	_, err := c.rt().AddRule(ctx, &routercmd.AddRuleRequest{
		Config:       serial.ToTypedMessage(cfg),
		ShouldAppend: true,
	})
	if err != nil {
		return fmt.Errorf("AddRule %s: %w", r.RuleTag, err)
	}
	return nil
}

// RemoveUserRule удаляет правило по ruleTag горячо.
func (c *Client) RemoveUserRule(ctx context.Context, ruleTag string) error {
	_, err := c.rt().RemoveRule(ctx, &routercmd.RemoveRuleRequest{RuleTag: ruleTag})
	if err != nil {
		return fmt.Errorf("RemoveRule %s: %w", ruleTag, err)
	}
	return nil
}

// ReplaceRules атомарно заменяет ВЕСЬ набор routing rules (shouldAppend=false).
// Главный механизм failover без обрыва: чужие правила не изменились → чужие сессии живут.
// Порядок правил сохраняется (per-user выше catch-all). Балансировщики тоже передаются.
// AppendRules — добавляет правила поверх существующих (ShouldAppend=true).
func (c *Client) AppendRules(ctx context.Context, rules []*router.RoutingRule) error {
	cfg := &router.Config{Rule: rules}
	_, err := c.rt().AddRule(ctx, &routercmd.AddRuleRequest{
		Config:       serial.ToTypedMessage(cfg),
		ShouldAppend: true,
	})
	if err != nil {
		return fmt.Errorf("AppendRules: %w", err)
	}
	return nil
}

func (c *Client) ReplaceRules(ctx context.Context, rules []*router.RoutingRule, balancers []*router.BalancingRule) error {
	if len(c.paths) != 0 {
		live, err := c.outboundTags(ctx)
		if err != nil {
			return err
		}
		rules, err = c.pathRules(rules, live)
		if err != nil {
			return err
		}
	}
	return c.publishRules(ctx, rules, balancers)
}

func (c *Client) publishRules(ctx context.Context, rules []*router.RoutingRule, balancers []*router.BalancingRule) error {
	cfg := &router.Config{Rule: rules, BalancingRule: balancers}
	_, err := c.rt().AddRule(ctx, &routercmd.AddRuleRequest{
		Config:       serial.ToTypedMessage(cfg),
		ShouldAppend: false,
	})
	if err != nil {
		return fmt.Errorf("ReplaceRules: %w", err)
	}
	return nil
}

// SwapUserRule меняет ноду клиента без микрозазора: add нового (v2 ruleTag) → remove старого.
// Новые соединения сразу на новой ноде, установленные доживают.
func (c *Client) SwapUserRule(ctx context.Context, oldRuleTag string, newRule UserRule) error {
	if err := c.AddUserRule(ctx, newRule); err != nil {
		return err
	}
	// remove старого после add нового (микрозазор минимален, новые уже на новой ноде)
	if err := c.RemoveUserRule(ctx, oldRuleTag); err != nil {
		return fmt.Errorf("swap remove old %s: %w", oldRuleTag, err)
	}
	return nil
}

// ListRules возвращает текущие правила (tag outbound + ruleTag).
func (c *Client) ListRules(ctx context.Context) ([]*routercmd.ListRuleItem, error) {
	resp, err := c.rt().ListRule(ctx, &routercmd.ListRuleRequest{})
	if err != nil {
		return nil, fmt.Errorf("ListRule: %w", err)
	}
	return resp.Rules, nil
}

// TestRoute проверяет какой outbound выберет ядро для клиента БЕЗ трафика.
// email + inboundTag → OutboundTag/RuleTag (базовый UUID, без страновых профилей).
func (c *Client) TestRoute(ctx context.Context, inboundTag, email string) (*routercmd.RoutingContext, error) {
	return c.TestRoutingContext(ctx, &routercmd.RoutingContext{
		InboundTag: inboundTag,
		User:       email,
		TargetPort: 443,
		Network:    xnet.Network_TCP,
	})
}

// TraceOutbound resolves only active paths. A switch must not change the
// binding between the live probe and the lookup.
func (c *Client) TraceOutbound(ctx context.Context, rc *routercmd.RoutingContext) (string, error) {
	if !c.rulesMu.TryLock() {
		return "", fmt.Errorf("routing update in progress")
	}
	defer c.UnlockRules()
	live, err := c.TestRoutingContext(ctx, rc)
	if err != nil {
		return "", err
	}
	tag := live.GetOutboundTag()
	for node, path := range c.paths {
		if path.tag == tag {
			return node, nil
		}
	}
	return tag, nil
}

// TestRoutingContext checks a specific route without opening a connection.
func (c *Client) TestRoutingContext(ctx context.Context, rc *routercmd.RoutingContext) (*routercmd.RoutingContext, error) {
	resp, err := c.rt().TestRoute(ctx, &routercmd.TestRouteRequest{RoutingContext: rc})
	if err != nil {
		return nil, fmt.Errorf("TestRoute %s: %w", rc.GetUser(), err)
	}
	return resp, nil
}

// QueryStats возвращает статистику по паттерну (reset=true для дельты за окно).
// Паттерны: "outbound>>>node-de-1>>>traffic>>>downlink", "user>>>email>>>traffic>>>downlink".
// Кэш TTL 3с для reset=false (client_activity, reevaluate — один gRPC вместо двух).
// reset=true (биллинг) — без кэша (сбрасывает счётчики).
func (c *Client) QueryStats(ctx context.Context, pattern string, reset bool) ([]*statscmd.Stat, error) {
	if err := c.statsMu.acquire(ctx); err != nil {
		return nil, err
	}
	defer c.statsMu.Unlock()
	if reset {
		// A reset invalidates every cached pattern, including partial RPC failures.
		c.clearStatsCacheLocked()
		return c.queryStatsRPC(ctx, pattern, true)
	}
	if c.statsCachePat == pattern && time.Since(c.statsCacheAt) < statsTTL {
		return cloneStats(c.statsCache), nil
	}
	return c.refreshStatsLocked(ctx, pattern)
}

const statsTTL = 3 * time.Second
const activityPattern = ">>>traffic>>>"

func (c *Client) refreshStatsLocked(ctx context.Context, pattern string) ([]*statscmd.Stat, error) {
	stats, err := c.queryStatsRPC(ctx, pattern, false)
	if err != nil {
		c.activityStats, c.activityAt = nil, time.Time{}
		return nil, err
	}
	c.statsCache = cloneStats(stats)
	c.statsCacheAt = time.Now()
	c.statsCachePat = pattern
	if pattern == activityPattern {
		c.activityStats, c.activityAt = c.statsCache, c.statsCacheAt
	}
	return stats, nil
}

// ActivityStats returns the measurement time, not the time of a cache hit.
// Only display accepts user-only samples; QueryStats must return the entire pattern.
func (c *Client) ActivityStats(ctx context.Context) ([]*statscmd.Stat, time.Time, error) {
	if err := c.statsMu.acquire(ctx); err != nil {
		return nil, time.Time{}, err
	}
	defer c.statsMu.Unlock()
	if time.Since(c.activityAt) < statsTTL {
		return cloneStats(c.activityStats), c.activityAt, nil
	}
	stats, err := c.refreshStatsLocked(ctx, activityPattern)
	return stats, c.activityAt, err
}

// UserTrafficCounters reads a fresh cumulative snapshot. The activity cache is
// deliberately bypassed: an intervening core restart can change the baseline.
func (c *Client) UserTrafficCounters(ctx context.Context) (map[string]int64, error) {
	if err := c.statsMu.acquire(ctx); err != nil {
		// Preserve the same gRPC cancellation code as an in-flight call.
		return nil, status.FromContextError(err).Err()
	}
	defer c.statsMu.Unlock()
	stats, err := c.queryStatsRPC(ctx, "user>>>", false)
	if err != nil {
		c.activityStats, c.activityAt = nil, time.Time{}
		return nil, err
	}
	c.activityStats, c.activityAt = stats, time.Now()
	values := make(map[string]int64, len(stats))
	for _, st := range stats {
		values[st.GetName()] += st.GetValue()
	}
	return values, nil
}

// clearStatsCacheLocked requires statsMu.
func (c *Client) clearStatsCacheLocked() {
	c.activityStats, c.activityAt = nil, time.Time{}
	c.statsCache = nil
	c.statsCacheAt = time.Time{}
	c.statsCachePat = ""
}

func cloneStats(stats []*statscmd.Stat) []*statscmd.Stat {
	out := make([]*statscmd.Stat, len(stats))
	for i, stat := range stats {
		if stat != nil {
			out[i] = proto.Clone(stat).(*statscmd.Stat)
		}
	}
	return out
}

// QuotaBaseline bypasses the activity cache. One prefix RPC covers both directions;
// retry once with a bounded per-attempt timeout, otherwise leave the period pending.
func (c *Client) QuotaBaseline(ctx context.Context, email string) (int64, int64, bool) {
	if c == nil {
		return 0, 0, false
	}
	prefix := "user>>>" + email + ">>>traffic>>>"
	for i := 0; i < 2 && ctx.Err() == nil; i++ {
		attempt, cancel := context.WithTimeout(ctx, time.Second)
		stats, err := c.queryStatsRPC(attempt, prefix, false)
		cancel()
		if err != nil {
			continue
		}
		var up, down int64
		var haveUp, haveDown bool
		for _, s := range stats {
			switch s.GetName() {
			case prefix + "uplink":
				haveUp = true
				up += s.GetValue()
			case prefix + "downlink":
				haveDown = true
				down += s.GetValue()
			}
		}
		if haveUp && haveDown {
			return up, down, true
		}
	}
	return 0, 0, false
}

// FreshCounter is the uncached point fallback after a failed batch.
func (c *Client) FreshCounter(ctx context.Context, name string, requirePresent bool) (int64, bool) {
	stats, err := c.queryStatsRPC(ctx, name, false)
	if err != nil {
		return 0, false
	}
	var value int64
	found := false
	for _, s := range stats {
		if s.GetName() == name {
			found = true
			value += s.GetValue()
		}
	}
	return value, found || !requirePresent
}

func (c *Client) queryStatsRPC(ctx context.Context, pattern string, reset bool) ([]*statscmd.Stat, error) {
	stats := c.st()
	if stats == nil {
		return nil, fmt.Errorf("stats unavailable")
	}
	resp, err := stats.QueryStats(ctx, &statscmd.QueryStatsRequest{Pattern: pattern, Reset_: reset})
	if err != nil {
		return nil, fmt.Errorf("QueryStats %s: %w", pattern, err)
	}
	if resp == nil {
		return nil, fmt.Errorf("QueryStats: missing response")
	}
	return resp.Stat, nil
}

// OnlineUsers возвращает список онлайн-клиентов (email).
// УРОК ядра 26.11.9: GetAllOnlineUsers отдаёт КЛЮЧИ online-карт
// ("user>>>email>>>online"), не голые email — нормализуем здесь.
// Управляющие решения и health probes требуют свежего состояния: TTL-кэш здесь
// скрывает отключения и перезапуски ядра, нарушая sticky-переключение.
func (c *Client) OnlineUsers(ctx context.Context) ([]string, error) {
	stats := c.st()
	if stats == nil {
		return nil, fmt.Errorf("GetAllOnlineUsers: stats unavailable")
	}
	resp, err := stats.GetAllOnlineUsers(ctx, &statscmd.GetAllOnlineUsersRequest{})
	if err == nil && resp == nil {
		return nil, fmt.Errorf("GetAllOnlineUsers: missing response")
	}
	if err != nil {
		return nil, fmt.Errorf("GetAllOnlineUsers: %w", err)
	}
	seen := make(map[string]bool, len(resp.Users))
	var out []string
	for _, u := range resp.Users {
		if strings.HasPrefix(u, "user>>>") && strings.HasSuffix(u, ">>>online") {
			u = strings.TrimSuffix(strings.TrimPrefix(u, "user>>>"), ">>>online")
		}
		if !seen[u] {
			out = append(out, u)
			seen[u] = true
		}
	}
	c.flowMu.Lock()
	for email := range c.managedFlows {
		if !seen[email] {
			out = append(out, email)
		}
	}
	c.flowMu.Unlock()
	return out, nil
}

// TrackManagedFlow binds the slot to an authorized relay's lifetime, not to
// the credentials lookup deadline or the existence of a provisioned peer.
func (c *Client) TrackManagedFlow(ctx context.Context, email string) {
	if email == "" || ctx.Err() != nil {
		return
	}
	c.flowMu.Lock()
	if c.managedFlows == nil {
		c.managedFlows = make(map[string]int)
	}
	c.managedFlows[email]++
	c.flowMu.Unlock()
	context.AfterFunc(ctx, func() {
		c.flowMu.Lock()
		defer c.flowMu.Unlock()
		c.managedFlows[email]--
		if c.managedFlows[email] == 0 {
			delete(c.managedFlows, email)
		}
	})
}

// OnlineIPs возвращает IP-адреса онлайн-клиента (email) с timestamp последнего пакета.
// УРОК (P1 #11, 3x-ui ipLimit gRPC GetStatsOnlineIpList): per-client IP-лимит.
// name = "user>>>email>>>online". map[ip]unixTs.
func (c *Client) OnlineIPs(ctx context.Context, email string) (map[string]int64, error) {
	resp, err := c.st().GetStatsOnlineIpList(ctx, &statscmd.GetStatsRequest{
		Name: "user>>>" + email + ">>>online",
	})
	if err != nil {
		return nil, err
	}
	return resp.Ips, nil
}

// AddUser добавляет клиента в inbound горячо (HandlerService.AlterInbound AddUserOperation).
// УРОК (паника xray): account ДОЛЖЕН соответствовать протоколу inbound'а!
// vless.Account в trojan-inbound → panic «interface conversion: *vless.MemoryAccount,
// not *trojan.MemoryAccount» → xray падает. protoName: "vless"/"trojan"/"vmess".
func (c *Client) AddUser(ctx context.Context, inboundTag, email, uuid, flow string) error {
	return c.AddUserProto(ctx, inboundTag, email, uuid, flow, "vless")
}

// AddUserProto — AddUser с явным протоколом inbound'а (vless/trojan/vmess/hysteria2).
// trojan: password=uuid; vmess: id=uuid; hysteria2: auth=uuid (account.Auth).
func (c *Client) AddUserProto(ctx context.Context, inboundTag, email, uuid, flow, protoName string) error {
	var account *serial.TypedMessage
	switch protoName {
	case "trojan":
		account = serial.ToTypedMessage(&trojan.Account{Password: uuid})
	case "vmess":
		account = serial.ToTypedMessage(&vmess.Account{Id: uuid})
	case "hysteria2", "hysteria":
		account = serial.ToTypedMessage(&hyaccount.Account{Auth: uuid})
	default: // vless
		account = serial.ToTypedMessage(&vless.Account{Id: uuid, Flow: flow})
	}
	user := &protocol.User{Email: email, Account: account}
	op := &proxycmd.AddUserOperation{User: user}
	_, err := c.hd().AlterInbound(ctx, &proxycmd.AlterInboundRequest{
		Tag:       inboundTag,
		Operation: serial.ToTypedMessage(op),
	})
	if err != nil {
		return fmt.Errorf("AddUser %s: %w", email, err)
	}
	return nil
}

// RemoveUser удаляет клиента из inbound горячо (RemoveUserOperation по email).
// Активные сессии не рвутся мгновенно (для жёсткого бана нужен drop коннектов — later).
func (c *Client) RemoveUser(ctx context.Context, inboundTag, email string) error {
	op := &proxycmd.RemoveUserOperation{Email: email}
	_, err := c.hd().AlterInbound(ctx, &proxycmd.AlterInboundRequest{
		Tag:       inboundTag,
		Operation: serial.ToTypedMessage(op),
	})
	if err != nil {
		return fmt.Errorf("RemoveUser %s: %w", email, err)
	}
	return nil
}

// AddInbound создаёт inbound горячо (HandlerService.AddInbound, без рестарта Xray).
// УРОК (владелец): не ограничены 3X-UI — любой протокол/транспорт Xray 26.x.
// inboundJSON — полный JSON inbound'а (как в config.json): tag/listen/port/protocol/settings/streamSettings.
// Конвертация JSON→protobuf через core.LoadConfig (штатный парсер Xray).
func (c *Client) AddInbound(ctx context.Context, inboundJSON string) error {
	cfg, err := loadInboundConfig(inboundJSON)
	if err != nil {
		return fmt.Errorf("parse inbound: %w", err)
	}
	_, err = c.hd().AddInbound(ctx, &proxycmd.AddInboundRequest{Inbound: cfg})
	if err != nil {
		return fmt.Errorf("AddInbound: %w", err)
	}
	return nil
}

// RemoveInbound удаляет inbound горячо (HandlerService.RemoveInbound по tag).
func (c *Client) RemoveInbound(ctx context.Context, tag string) error {
	_, err := c.hd().RemoveInbound(ctx, &proxycmd.RemoveInboundRequest{Tag: tag})
	if err != nil {
		return fmt.Errorf("RemoveInbound %s: %w", tag, err)
	}
	return nil
}
