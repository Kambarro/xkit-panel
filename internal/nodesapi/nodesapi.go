// Package nodesapi — HTTP-домен нод панели (этап 1.4, шаг 2.7): ёмкость,
// биллинг-бюджет трафика, история качества. Логика перенесена из internal/api;
// обращений к Xray/SSH здесь нет — только Store.
package nodesapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/systemapi"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
)

// API — обработчики домена нод.
type API struct {
	readOnline func(context.Context) map[string]bool
	Store      *store.Store

	// Инъекции: домен нод не создаёт контроллер балансировщика и не пишет
	// мастер-конфиг сам — действия приходят из api через Deps.
	ctrl             func() *balancer.Controller
	pushAssignmentFn func(ctx context.Context, email, country string) error
	execFn           func(query string, args ...any) error
	getNodeFn        func(id string) *store.Node
	removeOutbFn     func(id string)
	restartFn        func() error
	// XrayPinned — парная версия xray (инвариант go.mod ↔ бинарь);
	// ValidVersion — проверка формата X.Y.Z перед подстановкой в SSH-скрипт (SEC-02).
	XrayPinned   string
	ValidVersion func(string) bool
	// Releases — релизы GitHub (полный список с флагом prerelease); кеш и
	// сеть остаются в api, чтобы тесты могли подменять кеш.
	Releases func(repo string, n int) []Release

	// Туннель/транспорт: мастер-конфиг, xray и survey живут в api.
	ParamsFromCfg    func(tr, host string, port int, cfg string) tunnel.Params
	ApplyBothEnds    func(nodeID, host string, tp tunnel.Params) error
	SurveyRunning    func(nodeID string) bool
	GenKeys          func() (string, string, error)
	ValidTunnelField func(string) bool
	SyncFirewall     func()

	MasterSnapshot        func() ([]byte, error)
	WriteMasterConfig     func([]byte) error
	VerifyMTU             func(cfg []byte, section, tag string, mtu int) error
	IPv4OnlyDNS           func() map[string]any
	FreedomIPv4           func(tag string) map[string]any
	AWGState              func(nodeID string) (running bool, port int)
	StartAWG              func(nodeID, host string, awgPort int) error
	StopAWGPersist        func(nodeID string)
	StartApplyJob         func(nodeID, kind string, run func() error) (string, bool)
	SetJobTransport       func(nodeID, transport string)
	DeliverNodeConfig     func(nodeID, host, cfg string) error
	RewriteMasterOutbound func(nodeID string, mob map[string]any) error
	UserProto             func(proto string) bool
	AWGSocksPort          func(nodeID string) (port int, running bool)
	StopAWGAndRestore     func(nodeID string)
	XrayAvailable         func() bool
	XrayAddInbound        func(ctx context.Context, inboundJSON string) error
	XrayRemoveInbound     func(ctx context.Context, tag string) error
	XrayLockRules         func()
	XrayUnlockRules       func()
	XrayRemoveUserRule    func(ctx context.Context, tag string)
	InsertSurveyRule      func(ctx context.Context, ruleTag, inboundTag, nodeID string) error
	UnregisterSurveyRule  func(ruleTag string)
	ProvisionStep         func(id string, step int, name string)
	ProvisionError        func(id, message string)
	ProvisionDone         func(id string)
	TotalSteps            int
	NewUUID               func() string
	// MasterPublicIP — внешний IP мастера (кешированный): для restrict
	// authorized_keys ноды (from="<ip>",restrict). nil → restrict не ставится.
	MasterPublicIP func() string
}

// New — конструктор для хендлеров, которым нужен только Store.
func New(st *store.Store) *API { return &API{Store: st} }

// Deps — зависимости домена.
type Deps struct {
	ReadOnline      func(context.Context) map[string]bool
	Store           *store.Store
	Ctrl            func() *balancer.Controller
	PushAssignment  func(ctx context.Context, email, country string) error
	Exec            func(query string, args ...any) error
	GetNode         func(id string) *store.Node
	RemoveMasterOut func(id string)
	RestartXray     func() error
	XrayPinned      string
	ValidVersion    func(string) bool
	Releases        func(repo string, n int) []Release

	ParamsFromCfg    func(tr, host string, port int, cfg string) tunnel.Params
	ApplyBothEnds    func(nodeID, host string, tp tunnel.Params) error
	SurveyRunning    func(nodeID string) bool
	GenKeys          func() (string, string, error)
	ValidTunnelField func(string) bool
	SyncFirewall     func()

	MasterSnapshot        func() ([]byte, error)
	WriteMasterConfig     func([]byte) error
	VerifyMTU             func(cfg []byte, section, tag string, mtu int) error
	IPv4OnlyDNS           func() map[string]any
	FreedomIPv4           func(tag string) map[string]any
	AWGState              func(nodeID string) (running bool, port int)
	StartAWG              func(nodeID, host string, awgPort int) error
	StopAWGPersist        func(nodeID string)
	StartApplyJob         func(nodeID, kind string, run func() error) (string, bool)
	SetJobTransport       func(nodeID, transport string)
	DeliverNodeConfig     func(nodeID, host, cfg string) error
	RewriteMasterOutbound func(nodeID string, mob map[string]any) error
	UserProto             func(proto string) bool
	AWGSocksPort          func(nodeID string) (port int, running bool)
	StopAWGAndRestore     func(nodeID string)
	XrayAvailable         func() bool
	XrayAddInbound        func(ctx context.Context, inboundJSON string) error
	XrayRemoveInbound     func(ctx context.Context, tag string) error
	XrayLockRules         func()
	XrayUnlockRules       func()
	XrayRemoveUserRule    func(ctx context.Context, tag string)
	InsertSurveyRule      func(ctx context.Context, ruleTag, inboundTag, nodeID string) error
	UnregisterSurveyRule  func(ruleTag string)
	ProvisionStep         func(id string, step int, name string)
	ProvisionError        func(id, message string)
	ProvisionDone         func(id string)
	TotalSteps            int
	NewUUID               func() string
	// MasterPublicIP — внешний IP мастера (кешированный): для restrict
	// authorized_keys ноды (from="<ip>",restrict). nil → restrict не ставится.
	MasterPublicIP func() string
}

// NewDeps — конструктор с зависимостями.
func NewDeps(d Deps) *API {
	return &API{Store: d.Store, readOnline: d.ReadOnline, ctrl: d.Ctrl, pushAssignmentFn: d.PushAssignment, execFn: d.Exec, getNodeFn: d.GetNode,
		removeOutbFn: d.RemoveMasterOut, restartFn: d.RestartXray,
		XrayPinned: d.XrayPinned, ValidVersion: d.ValidVersion, Releases: d.Releases,
		ParamsFromCfg: d.ParamsFromCfg, ApplyBothEnds: d.ApplyBothEnds, SurveyRunning: d.SurveyRunning,
		GenKeys: d.GenKeys, ValidTunnelField: d.ValidTunnelField, SyncFirewall: d.SyncFirewall,
		MasterSnapshot: d.MasterSnapshot, WriteMasterConfig: d.WriteMasterConfig, VerifyMTU: d.VerifyMTU,
		IPv4OnlyDNS: d.IPv4OnlyDNS, FreedomIPv4: d.FreedomIPv4, AWGState: d.AWGState,
		StartAWG: d.StartAWG, StopAWGPersist: d.StopAWGPersist, StartApplyJob: d.StartApplyJob,
		SetJobTransport: d.SetJobTransport, DeliverNodeConfig: d.DeliverNodeConfig,
		RewriteMasterOutbound: d.RewriteMasterOutbound, UserProto: d.UserProto,
		AWGSocksPort: d.AWGSocksPort, StopAWGAndRestore: d.StopAWGAndRestore, XrayAvailable: d.XrayAvailable,
		XrayAddInbound: d.XrayAddInbound, XrayRemoveInbound: d.XrayRemoveInbound, XrayLockRules: d.XrayLockRules,
		XrayUnlockRules: d.XrayUnlockRules, XrayRemoveUserRule: d.XrayRemoveUserRule,
		InsertSurveyRule: d.InsertSurveyRule, UnregisterSurveyRule: d.UnregisterSurveyRule,
		ProvisionStep: d.ProvisionStep, ProvisionError: d.ProvisionError, ProvisionDone: d.ProvisionDone,
		TotalSteps: d.TotalSteps, NewUUID: d.NewUUID, MasterPublicIP: d.MasterPublicIP}
}

func (a *API) exec(query string, args ...any) error {
	if a.execFn == nil {
		return fmt.Errorf("exec недоступен")
	}
	return a.execFn(query, args...)
}

// allNodes — все ноды (включая выключенные): нужны для сводок качества.
func (a *API) allNodes() []store.Node {
	nodes, err := a.Store.AllNodes()
	if err != nil {
		return nil
	}
	return nodes
}

// SSHPort — SSH-порт ноды по host с фолбэком 22.
func (a *API) SSHPort(host string) int {
	port := 22
	if a.Store != nil {
		_ = a.Store.DB().QueryRow(`SELECT ssh_port FROM nodes WHERE host=? ORDER BY updated_at DESC LIMIT 1`, host).Scan(&port)
	}
	if port < 1 || port > 65535 {
		return 22
	}
	return port
}

// POST /api/nodes/capacity {id, capacity} — ёмкость ноды (клиентов = 100% загрузки).
// capacity=0 → используется дефолт из настроек балансировщика.
func (a *API) SetCapacity(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"`
		Capacity int    `json:"capacity"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	if err := a.Store.SetNodeCapacity(req.ID, req.Capacity); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node", "ok", "ёмкость ноды "+req.ID+" изменена", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": req.ID, "capacity": req.Capacity})
}

// nodeBilling — GET /api/nodes/billing?id=... : бюджет ноды.
func (a *API) Billing(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id required", 400)
		return
	}
	b := a.Store.GetNodeBilling(id)
	httpx.WriteJSON(w, map[string]any{
		"limit_gb": b.LimitGB, "used_bytes": b.UsedBytes, "reset_day": b.ResetDay,
		"period_start": b.PeriodStart, "multiplier": b.Multiplier,
		"pct": b.Pct(), "alert_sent": b.AlertSent, "threshold": b.Threshold, "limited": b.Limited(),
	})
}

// setNodeBilling — POST /api/nodes/billing {id, limit_gb, reset_day, multiplier}.
func (a *API) SetBilling(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID         string  `json:"id"`
		LimitGB    int     `json:"limit_gb"`
		Threshold  *int    `json:"threshold"`
		ResetDay   int     `json:"reset_day"`
		Multiplier float64 `json:"multiplier"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		http.Error(w, "id required", 400)
		return
	}
	var threshold []int
	if body.Threshold != nil {
		threshold = append(threshold, *body.Threshold)
	}
	if body.LimitGB < 0 || body.LimitGB > 8589934591 || (body.Threshold != nil && (*body.Threshold < 1 || *body.Threshold > 100)) {
		http.Error(w, "invalid limit or threshold", 400)
		return
	}
	if err := a.Store.SetNodeBilling(body.ID, body.LimitGB, body.ResetDay, body.Multiplier, threshold...); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node_billing", "ok", "бюджет ноды "+body.ID+" обновлён", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": body.ID})
}

// resetNodeBilling — POST /api/nodes/billing/reset {id}: ручной сброс периода.
func (a *API) ResetBilling(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		http.Error(w, "id required", 400)
		return
	}
	if err := a.Store.ResetNodeBillingPeriod(body.ID, util.NowUnix()); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node_billing", "ok", "трафик ноды "+body.ID+" сброшен вручную", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true})
}

// GET /api/nodes/quality?id=<nodeID>&period=1h|24h|7d|30d — история качества ноды.
// Агрегаты: uptime%, avg/max latency, avg load, online + график (downsample).
func (a *API) Quality(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "24h"
	}
	sec := systemapi.PeriodSeconds(period)
	now := time.Now().Unix()
	since := now - int64(sec)
	samples, _ := a.Store.NodeSamplesSince(id, since)
	uptime, avgLat, maxLat, avgLoad, total := a.Store.NodeQualityStats(id, since)
	// текущие метрики ноды
	var curLat, curUptime, curScore float64
	var health string
	a.Store.DB().QueryRow(`SELECT latency_ms,uptime_pct,quality_score,health FROM nodes WHERE id=?`, id).Scan(&curLat, &curUptime, &curScore, &health)
	graph := DownsampleNode(samples, 200)
	httpx.WriteJSON(w, map[string]any{
		"id": id, "period": period, "samples": total, "since": since, "until": now,
		"uptime_pct": uptime, "avg_latency_ms": avgLat, "max_latency_ms": maxLat, "avg_load_pct": avgLoad,
		"current_latency_ms": curLat, "current_uptime_pct": curUptime, "quality_score": curScore, "health": health,
		"graph": graph,
	})
}

// GET /api/nodes/quality/all — сравнение всех нод по качеству (для выбора/ранжирования).
func (a *API) QualityAll(w http.ResponseWriter, r *http.Request) {
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "24h"
	}
	since := time.Now().Unix() - int64(systemapi.PeriodSeconds(period))
	all, err := a.Store.AllNodesFull()
	if err != nil {
		http.Error(w, "ноды недоступны", http.StatusInternalServerError)
		return
	}
	type nq struct {
		ID           string  `json:"id"`
		Name         string  `json:"name"`
		Country      string  `json:"country"`
		Health       string  `json:"health"`
		LatencyMs    float64 `json:"latency_ms"`
		UptimePct    float64 `json:"uptime_pct"`
		QualityScore float64 `json:"quality_score"`
		Usage
	}
	// Historical assignments must not inflate counts, and a read failure
	// must not be presented as a successfully measured empty node.
	cur, err := a.Store.CurrentAssignments()
	if err != nil {
		http.Error(w, "назначения недоступны", http.StatusInternalServerError)
		return
	}
	var online map[string]bool
	if a.readOnline != nil {
		online = a.readOnline(r.Context())
	}
	bs, err := a.Store.BalancerSettingsChecked()
	if err != nil {
		http.Error(w, "настройки балансировщика недоступны", http.StatusInternalServerError)
		return
	}
	usage := NodeUsage(all, cur, online, bs.DefaultCapacity)
	var out []nq
	for _, n := range all {
		// uptime за период из истории (точнее чем текущий 24h)
		up, _, _, _, _ := a.Store.NodeQualityStats(n.ID, since)
		if up == 0 {
			up = n.UptimePct
		}
		out = append(out, nq{n.ID, n.Name, n.Country, n.Health, n.LatencyMs, up, n.QualityScore, usage[n.ID]})
	}
	// сортировка по quality_score DESC (лучшие сверху)
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].QualityScore > out[i].QualityScore {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if out == nil {
		out = []nq{}
	}
	httpx.WriteJSON(w, map[string]any{"period": period, "nodes": out})
}

func DownsampleNode(samples []store.NodeSample, maxPoints int) []store.NodeSample {
	if len(samples) <= maxPoints {
		return samples
	}
	// шаг округляем ВВЕРХ: иначе при 500→200 получалось 250 точек (кап нарушался)
	step := (len(samples) + maxPoints - 1) / maxPoints
	if step < 1 {
		step = 1
	}
	var out []store.NodeSample
	for i := 0; i < len(samples); i += step {
		out = append(out, samples[i])
	}
	return out
}

// POST /api/nodes/quality/reset {id} — сброс статистики качества ноды.
func (a *API) QualityReset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	if err := a.Store.ResetNodeSamples(body.ID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node_quality", "ok", "статистика качества ноды сброшена", fmt.Sprintf(`{"node":%q}`, body.ID))
	httpx.WriteJSON(w, map[string]any{"ok": true})
}
