// Package api — HTTP API XKIT Panel (chi). Дашборд/балансировщик/клиенты/ноды/настройки.
// Control plane: читает SQLite store, пушит изменения в Xray через gRPC (balancer).
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/kambarro/xkit-panel/internal/antifilter"
	"github.com/kambarro/xkit-panel/internal/apikeys"
	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/clientactivity"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/notify"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
	"github.com/kambarro/xkit-panel/internal/sysinfo"
	"github.com/kambarro/xkit-panel/internal/systemapi"
	"github.com/kambarro/xkit-panel/internal/tgproxy"
	"github.com/kambarro/xkit-panel/internal/xray"
)

type Server struct {
	fleet         fleetTracker
	nodePaths     sync.Map
	sshHistory    nodesapi.SSHHistory
	pathGuard     sync.Mutex
	pathOps       *pathOperations
	cascadeChecks *cascadeChecks
	storageMu     sync.Mutex
	storageJob    storageTracker
	cover         coverControl
	doctorSSH     sshControl
	doctorBusy    atomic.Bool
	dnsBusy       atomic.Bool
	dnsPlans      dnsPolicyPlans
	inboundRepair sync.RWMutex // Doctor owns the gate exclusively through rollback.
	doctorLast    atomic.Pointer[doctorSnapshot]
	store         *store.Store
	xray          *xray.Client
	bal           *balancer.Balancer
	ctrl          *balancer.Controller
	activity      clientactivity.Tracker
	botMgr        *BotManager
	backupMgr     *backup.Manager
	backupDir     string
	auth          *auth.Auth
	version       string
	domain        string
	master        subscription.MasterParams
	awgMu         awgState
	webhook       *notify.Webhook
	// Telegram-прокси (MTProto FakeTLS + Web Proxy), каскад через ноду
	tgTunnel           *tgproxy.Tunnel
	tgMgr              *tgproxy.Manager
	afMgr              *antifilter.Manager
	ctx                context.Context
	balancerSettingsMu sync.Mutex
	dispatcherMu       sync.Mutex
	wizardMu           sync.Mutex
	panelUpdateMu      sync.Mutex
	panelUpdate        panelUpdateState
	// rate-limit неудачных API-key попыток (per-IP); lazy-init.
	// R-14: sync.Once делает ленивую инициализацию потокобезопасной —
	// раньше конкурентные хендлеры гоняли указатель s.apiKeyFails без мьютекса.
	apiKeyFails     *apikeys.Limiter
	apiKeyFailsOnce sync.Once
	// R-03: секретный URL-префикс деплоя (из --secret), под которым смонтирован
	// API. APIKeyAuth сверяет КАНОНИЧЕСКИЙ (со снятым префиксом) путь, чтобы
	// защита /api/apikeys срабатывала и при /<secret>/api/apikeys. Пусто →
	// деплой без префикса (канонический путь = исходный).
	apiPrefix string
	// logFile — путь к текущему файлу технических логов (panel.log). Пусто, если
	// файловое логирование не включено (тогда /api/logs отдаёт пустой список).
	logFile string
	// RB-01: health URL с фактическим listen addr (задаётся из main.go).
	// Пусто → watchdog использует константный panelupdate.PanelHealthURL fallback.
	healthURL string
	// RB-06: пути маркера и долговечного результата (перезаписываются в тестах).
	rollbackMarkerPath string
	rollbackResultPath string
}

func NewServer(s *store.Store, x *xray.Client, version, domain string) *Server {
	srv := &Server{store: s, xray: x, bal: balancer.New(s, x), version: version, domain: domain,
		master:             subscription.MasterParams{Address: domain, Port: 443, SNI: domain, Fingerprint: "firefox", Flow: "xtls-rprx-vision"},
		rollbackMarkerPath: panelupdate.PanelRollbackMarker,
		rollbackResultPath: panelupdate.PanelRollbackResult,
	}
	srv.cover.driver = systemCover{srv}
	return srv
}

func (s *Server) SetController(c *balancer.Controller) {
	s.ctrl = c
	if s.xray != nil {
		s.cascadeChecks = &cascadeChecks{
			snapshot: probeMasterSnapshot,
			matches:  s.xray.CascadeMatches,
			check:    nodesapi.CheckCascade,
			https:    nodesapi.CheckCascadeHTTPS,
		}
	}
	c.SetCascadeProbe(s.observeNodePath)
	c.ProbeAWG = func(ctx context.Context, id string) (bool, float64) {
		if s.cascadeChecks == nil {
			return false, 0
		}
		d, err := s.probeActiveAWG(ctx, id, 0)
		if err != nil {
			return false, 0
		}
		return true, float64(d) / float64(time.Millisecond)
	}
	c.RevokeAWGFlows = s.revokeAWGFlows
}
func (s *Server) SetMaster(m subscription.MasterParams) { s.master = m }
func (s *Server) SetBotManager(m *BotManager) {
	s.botMgr = m
	if m != nil {
		m.control = s.botControl()
	}
}
func (s *Server) SetAuth(a *auth.Auth)         { s.auth = a }
func (s *Server) SetWebhook(w *notify.Webhook) { s.webhook = w }

// SetHealthURL задаёт URL локального health для rollback watchdog (RB-01).
// Вычисляется из --listen в main.go: "http://<listen>/api/health".
func (s *Server) SetHealthURL(u string) { s.healthURL = u }

// SetRollbackPaths переопределяет пути маркера/результата (для тестов, RB-06).
func (s *Server) SetRollbackPaths(marker, result string) {
	s.rollbackMarkerPath = marker
	s.rollbackResultPath = result
}

// HealthURL возвращает URL health для watchdog: field если задан, иначе const.
func (s *Server) HealthURL() string {
	if s.healthURL != "" {
		return s.healthURL
	}
	return panelupdate.PanelHealthURL
}

// LocalHealthHandler — публичный /api/health вне секретного префикса (RB-01).
// Только localhost получает versioned JSON; внешние запросы → 404 decoy,
// чтобы не утекала версия панели. Watchdog работает локально — проходит.
func (s *Server) LocalHealthHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalhostRequest(r) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<!doctype html><html><head><title>404 Not Found</title></head><body>404</body></html>")
			return
		}
		s.health(w, r)
	})
}

// isLocalhostRequest проверяет, что запрос пришёл с 127.0.0.1 / ::1.
func isLocalhostRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// SetAPIPrefix задаёт секретный URL-префикс деплоя (R-03). APIKeyAuth снимает
// его с r.URL.Path перед проверкой /api/apikeys, чтобы Bearer-блок управления
// ключами срабатывал под /<secret>/api/apikeys. "/" нормализуется в "" (деплой
// без префикса). Вызывается из cmd/panel/main.go после вычисления prefix.
func (s *Server) SetAPIPrefix(p string) {
	if p == "/" {
		p = ""
	}
	s.apiPrefix = p
}

// SetLogFile запоминает путь к файлу технических логов (panel.log) для
// эндпоинтов /api/logs и /api/logs/download. Пустая строка — файловое
// логирование выключено.
func (s *Server) SetLogFile(path string) { s.logFile = path }

const apiRequestTimeout = 240 * time.Second

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(apiRequestTimeout))
	r.Use(limitBody) // SEC-06: лимит тела запроса (MaxBytesReader) для JSON-декодеров
	r.Get("/api/panel-snapshot", s.panelSnapshot)
	r.Get("/api/dashboard", s.dashboard)
	r.Get("/api/sysstats", s.sysstatsHandler)
	r.Get("/api/balancer", s.balancerView)
	r.Get("/api/balancer/settings", s.balancerSettings)
	r.Post("/api/balancer/settings", s.balancerSettings)
	r.Get("/api/clients", s.clients)
	r.Get("/api/clients/activity", s.clientsActivity)
	r.Get("/api/nodes", s.nodes)
	r.Get("/api/doctor", s.doctorRun)
	r.Get("/api/doctor/ssh", s.doctorSSHPreview)
	r.Post("/api/doctor/ssh", s.doctorSSHMigrate)
	r.Post("/api/doctor/fix", s.doctorRepair)
	r.Post("/api/doctor/repair-ssh", s.repairMasterSSHProtection)
	r.Get("/api/doctor/report", s.doctorReport)
	r.Get("/api/settings", s.getSettings)
	r.Post("/api/settings", s.setSettings)
	r.Get("/api/health", s.health)
	r.Get("/api/system/versions", s.systemVersions)
	r.Get("/api/server/info", s.serverInfo)
	r.Post("/api/server/dns/check", s.checkServerDNS)
	r.Post("/api/server/dns/targets", s.dnsTargets)
	r.Post("/api/server/dns/system", s.systemDNS)
	r.Post("/api/server/dns/node", s.diagnoseNodeDNS)
	r.Post("/api/server/dns/policy", s.dnsPolicy)
	r.Post("/api/nodes/dns-path", s.nodeDNSPath)
	r.Post("/api/server/dns/resolvers", s.checkConfiguredResolvers)
	r.Get("/api/rental", s.rental)
	r.Post("/api/rental", s.rental)
	r.Get("/api/system/bbr", s.systemBBR)
	r.Post("/api/system/bbr", s.systemBBR)
	r.Get("/api/metrics", s.metricsHistory)
	r.Get("/api/storage", s.storage)
	r.Get("/api/storage/status", s.storageStatus)
	r.Post("/api/storage", s.storage)
	r.Get("/api/firewall", s.firewallStatus)
	r.Post("/api/firewall/sync", s.firewallSync)
	r.Post("/api/system/restart", s.systemRestart)
	r.Post("/api/system/update", s.systemUpdate)
	r.Get("/api/system/panel-update", s.panelUpdateCheck)
	r.Get("/api/system/panel-update/releases", s.panelUpdateReleases)
	r.Post("/api/system/panel-update", s.panelUpdateApply)
	r.Get("/api/system/panel-update/status", s.panelUpdateStatus)
	r.Post("/api/system/panel-update/install", s.panelUpdateInstall)
	r.Get("/api/system/panel-update/result", s.panelUpdateResult)
	r.Get("/api/system/xray-versions", s.xrayVersions)
	r.Post("/api/system/xray-fleet", s.startXrayFleet)
	r.Get("/api/system/xray-fleet", s.xrayFleetStatus)
	r.Get("/api/fail2ban", s.fail2banStatus)
	r.Post("/api/fail2ban/unban", s.fail2banUnban)
	r.Post("/api/fail2ban/setup", s.fail2banSetupNode)
	r.Post("/api/nodes/capacity", s.setNodeCapacity)
	r.Post("/api/nodes/settings", s.nodeSettings)
	r.Post("/api/nodes/toggle", s.nodeToggle)
	r.Get("/api/nodes/quality", s.nodeQuality)
	r.Post("/api/nodes/quality/reset", s.nodeQualityReset)
	r.Get("/api/nodes/quality/all", s.nodesQualityAll)
	r.Get("/api/nodes/agent", s.nodeAgentMetrics)
	r.Post("/api/nodes/agent/install", s.nodeAgentInstall)
	r.Get("/api/nodes/path", s.nodePath)
	r.Post("/api/nodes/path", s.nodePath)
	r.Get("/api/nodes/transport/plan", s.nodeTransportPlan)
	r.Post("/api/nodes/transport", s.guardNodePath(s.changeNodeTransport))
	// survey транспортов каскада (background job + polling)
	r.Post("/api/nodes/survey", s.surveyStart)
	r.Get("/api/nodes/survey", s.surveyStatus)
	r.Get("/api/nodes/address-families", s.nodesAPI().AddressFamilies)
	r.Get("/api/nodes/provision-status", s.provisionStatus)
	r.Get("/api/nodes/tunnel", s.getNodeTunnel)
	r.Post("/api/nodes/tunnel/update", s.guardNodePath(s.updateNodeTunnel))
	r.Get("/api/mtu", s.getMTU)
	r.Post("/api/mtu/default", s.setMTUDefault)
	r.Post("/api/nodes/mtu", s.guardNodePath(s.setNodeMTU))
	r.Get("/api/nodes/apply-status", s.nodeApplyStatus)
	r.Post("/api/nodes/mtu-probe", s.probeNodeMTU)
	r.Post("/api/clients/mtu", s.setClientMTU)
	r.Post("/api/clients/mtu-probe", s.probeClientMTU)
	r.Post("/api/nodes/reboot", s.nodeReboot)
	r.Get("/api/nodes/versions", s.nodeVersions)
	r.Post("/api/nodes/update", s.nodeUpdate)
	r.Get("/api/nodes/check", s.nodeCheck)
	r.Get("/api/nodes/passport", s.nodePassport)
	r.Post("/api/nodes/passport", s.nodePassport)
	r.Post("/api/nodes/awg-cascade", s.guardNodePath(s.awgCascadeHandler))
	r.Get("/api/nodes/awg-cascade", s.awgCascadeStatus)
	r.Get("/api/nodes/awg-cascade/test", s.awgCascadeTest)
	// управление балансировщиком
	r.Post("/api/clients/create", s.createClient)
	r.Post("/api/clients/delete", s.deleteClient)
	r.Post("/api/clients/toggle", s.toggleClient)
	r.Post("/api/clients/renew", s.renewClient)
	r.Post("/api/clients/note", s.clientNote)
	r.Post("/api/assign", s.assignClient)
	r.Post("/api/failover", s.failoverNode)
	r.Post("/api/sync", s.syncRules)
	r.Get("/api/testroute", s.testRoute)
	r.Get("/api/rules", s.liveRules)
	r.Get("/api/subscription", s.clientSubscription)
	r.Get("/api/clients/crypto-link", s.clientCryptoLink)
	// per-client роутинг (P2: наш дефолт + кастом поверх)
	r.Get("/api/clients/routing", s.getClientRouting)
	r.Post("/api/clients/routing", s.setClientRouting)
	r.Post("/api/clients/routing/allow", s.setAllowRouting)
	r.Get("/api/clients/routing/deeplink", s.routingDeeplink)
	r.Get("/api/clients/ads-block", s.getClientAdsBlock)
	r.Post("/api/clients/ads-block", s.setClientAdsBlock)
	// дефолт-маршрутизация владельца (админ)
	r.Get("/api/routing/default", s.defaultRouting)
	r.Post("/api/routing/default", s.defaultRouting)
	r.Post("/api/routing/default/reset", s.resetDefaultRouting)
	r.Get("/api/routing/exclude-apps", s.excludeApps)
	r.Post("/api/routing/exclude-apps", s.excludeApps)
	r.Post("/api/routing/exclude-apps/reset", s.resetExcludeApps)
	// режим маршрутизации мастера (solo/ru-direct/antifilter) + always-правила владельца
	r.Get("/api/routing/mode", s.routingMode)
	r.Post("/api/routing/mode", s.routingMode)
	r.Post("/api/routing/trace", s.routeTrace)
	r.Post("/api/routing/antifilter/refresh", s.antifilterRefresh)
	r.Get("/api/master", s.masterInfo)
	r.Get("/api/qr", s.qrCode)
	r.Post("/api/password", s.changePassword)
	r.Post("/api/nodes/add", s.addNode)
	r.Post("/api/nodes/delete", s.guardNodePath(s.deleteNode))
	// трафик-бюджет ноды под биллинг хостера (P1 #5)
	r.Get("/api/nodes/billing", s.nodeBilling)
	r.Post("/api/nodes/billing", s.setNodeBilling)
	r.Post("/api/nodes/billing/warning", s.setNodeBillingWarning)
	r.Post("/api/nodes/billing/reset", s.resetNodeBilling)
	r.Get("/api/setup-status", s.setupStatus)
	// мастер первого запуска (протоколы ≥1, чеклист, завершение)
	r.Get("/api/wizard/protocols", s.wizardProtocols)
	r.Post("/api/wizard/protocols", s.wizardProtocols)
	r.Get("/api/wizard/checklist", s.wizardChecklist)
	r.Get("/api/wizard/subscription", s.wizardSubscription)
	r.Post("/api/wizard/done", s.wizardDone)
	// управление протоколами мастера (inbounds, горячо gRPC)
	r.Get("/api/inbounds", s.listInbounds)
	r.Get("/api/inbounds/get", s.getInbound)
	r.Get("/api/inbounds/cover", s.coverPreview)
	r.Post("/api/inbounds/cover", s.changeCover)
	r.Post("/api/inbounds", s.createInbound)
	r.Post("/api/inbounds/update", s.updateInbound)
	r.Post("/api/inbounds/delete", s.deleteInbound)
	r.Post("/api/inbounds/toggle", s.toggleInbound)
	// страна клиента (закрепление предпочтительной) + доступные страны
	r.Post("/api/clients/country", s.setClientCountry)
	r.Get("/api/countries", s.availableCountries)
	// HWID-лимит устройств (P0 #1, стандарт Happ)
	r.Post("/api/clients/hwid-limit", s.setHWIDLimit)
	r.Post("/api/clients/ip-limit", s.setIPLimit)
	r.Get("/api/clients/devices", s.clientDevices)
	r.Post("/api/clients/devices/remove", s.removeDevice)
	// автопродление (P0 #2)
	r.Post("/api/clients/autorenew", s.setAutoRenew)
	r.Get("/api/clients/autorenew", s.getAutoRenew)
	// invite-link самопривязки к TG-боту (P0 #4)
	r.Post("/api/clients/claim-link", s.claimLink)
	r.Post("/api/clients/unlink-tg", s.unlinkTG)
	// группы доступа/тарифы (P1 #8, squads)
	r.Get("/api/squads", s.listSquads)
	r.Post("/api/squads", s.saveSquad)
	r.Post("/api/squads/delete", s.deleteSquad)
	r.Post("/api/squads/assign", s.assignSquad)
	r.Post("/api/squads/bulk", s.bulkAssignSquad)
	r.Get("/api/clients/protocols", s.getClientProtocols)
	r.Post("/api/clients/protocols", s.setClientProtocols)
	// точки входа мастера / CDN-фронтинг (P1 #10)
	r.Get("/api/hosts", s.listHosts)
	r.Post("/api/hosts", s.addHost)
	r.Post("/api/hosts/delete", s.deleteHost)
	// сканер целей маскировки REALITY (порт из XKIT main)
	r.Post("/api/reality/scan", s.scanStart)
	r.Get("/api/reality/scan", s.scanStatus)
	// теги нод + bulk (P1 #13)
	r.Post("/api/nodes/tags", s.setNodeTags)
	r.Get("/api/nodes/by-tag", s.nodesByTag)
	r.Post("/api/nodes/bulk-delete", s.guardNodePath(s.bulkDeleteNodes))
	r.Post("/api/nodes/bulk-enable", s.bulkEnableNodes)
	r.Post("/api/nodes/delete-expired", s.guardNodePath(s.deleteExpiredNodes))
	r.Post("/api/nodes/test-tunnel", s.testTunnel)
	r.Post("/api/nodes/retunnel", s.guardNodePath(s.nodeRetunnel))
	r.Post("/api/nodes/migrate-ssh", s.guardNodePath(s.nodeMigrateSSH))
	r.Post("/api/nodes/repair-ufw", s.guardNodePath(s.repairNodeUFW))
	r.Post("/api/nodes/migrate-site", s.guardPathChange(s.nodeMigrateSite, true))
	// BUG-01: /api/countries занят availableCountries (схема {country,code} для UI).
	// Справочник стран перенесён на /api/countries/reference (chi молча перезатирал дубль).
	r.Get("/api/countries/reference", s.countries)
	r.Get("/api/events/rollback", s.eventsRollback)
	r.Post("/api/events/rollback", s.rollbackEvent)
	// B) технические логи: список с фильтрами + скачивание текущего файла.
	r.Get("/api/logs", s.logsList)
	r.Get("/api/logs/download", s.logsDownload)
	// C) события: список с фильтрами kind/severity/q + пагинация.
	r.Get("/api/events", s.eventsList)
	r.Get("/api/camo", s.camoStatus)
	r.Post("/api/camo/upload", s.camoUpload)
	r.Post("/api/camo/generate", s.camoGenerate)
	r.Post("/api/camo/sync-nodes", s.camoSyncNodes)
	r.Get("/api/tgproxy", s.tgproxyStatus)
	r.Post("/api/tgproxy/web", s.tgproxyWeb)
	r.Post("/api/tgproxy/update", s.tgproxyUpdate)
	// AmneziaWG сервер в процессе панели (amneziawg-go библиотека)
	r.Get("/api/amnezia", s.awgStatus)
	r.Post("/api/amnezia/enable", s.awgEnable)
	r.Post("/api/amnezia/peer", s.awgCreatePeer)
	r.Get("/api/amnezia/peer", s.awgPeerConf)
	r.Post("/api/amnezia/peer/delete", s.awgDeletePeer)
	// управление Telegram-ботом (меню в UI, без терминала)
	r.Get("/api/bot", s.botStatus)
	r.Post("/api/bot", s.botConfigure)
	r.Post("/api/bot/restart", s.botRestart)
	// бэкапы (настраиваемые, как в XKIT main)
	r.Get("/api/backup", s.backupStatus)
	r.Post("/api/backup/settings", s.backupConfigure)
	r.Post("/api/backup/create", s.backupCreate)
	r.Get("/api/backup/download", s.backupDownload)
	r.Post("/api/restore/analyze", s.restoreAnalyze)
	r.Post("/api/restore/apply", s.restoreApply)
	r.Get("/api/restore/status", s.restoreStatus)
	// webhook-уведомления (P1 #14)
	r.Get("/api/webhook", s.webhookStatus)
	r.Post("/api/webhook", s.webhookConfigure)
	r.Post("/api/webhook/test", s.webhookTest)
	// scoped API-ключи (задача 1.3.0): управление через админ-сессию.
	// Bearer-доступ на эти роуты запрещён в APIKeyAuth (403).
	r.Get("/api/apikeys", s.listAPIKeys)
	r.Post("/api/apikeys", s.createAPIKey)
	r.Delete("/api/apikeys/{id}", s.revokeAPIKey)
	return r
}

// writeJSON — тонкая обёртка над httpx.WriteJSON (единая реализация для api и
// доменных пакетов, этап 1.4).
func writeJSON(w http.ResponseWriter, v any) { httpx.WriteJSON(w, v) }

// sysStats — CPU/RAM хоста (лёгкий, без зависимостей).
func sysStats() (cpuPct float64, ramMB int) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	ramMB = int(m.Sys / 1024 / 1024)
	// CPU: грубо по loadavg через /proc (linux)
	cpuPct = sysinfo.ReadCPUPct()
	return
}

// sysstatsHandler — лёгкий эндпоинт для сайдбара: только CPU+RAM, без запросов к БД.
func (s *Server) sysstatsHandler(w http.ResponseWriter, r *http.Request) {
	cpu, _ := sysStats()
	hw := sysinfo.ReadHardware()
	writeJSON(w, map[string]any{
		"uptime": s.serviceUptimes(hw.UptimeSec),
		"cpu":    cpu, "ram": hw.RAMUsedMB, "ram_total_mb": hw.RAMTotalMB,
		"disk_total_gb": hw.DiskTotalGB, "disk_free_gb": hw.DiskFreeGB,
	})
}

// A nil sample is displayed as unavailable; it never means zero clients.
func (s *Server) onlineSample(ctx context.Context) map[string]bool {
	users, err := balancer.ReadOnline(ctx, s.xray)
	if err != nil {
		return nil
	}
	return users
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	cpu, _ := sysStats()
	hw := sysinfo.ReadHardware()
	// L-1 (аудит): ранее тут был мёртвый NodesByCountry("") → _ = nodes;
	// список нод для дашборда берём через allNodes() (AllNodesFull) ниже.
	allNodes, err := s.store.AllNodesFull()
	if err != nil {
		http.Error(w, "ноды недоступны", http.StatusInternalServerError)
		return
	}
	// JavaScript cannot distinguish adjacent byte counts beyond 2^53.
	type billingView struct {
		store.NodeBilling
		Reached bool `json:"warning_reached"`
		Stopped bool `json:"limited"`
	}
	type nodeView struct {
		balancer.ProbeStatus
		nodesapi.SSHState
		ID       string `json:"id"`
		Name     string `json:"name"`
		Country  string `json:"country"`
		Priority int    `json:"priority"`
		Host     string `json:"host"`
		Tunnel   string `json:"tunnel"`
		Health   string `json:"health"`
		nodesapi.Usage
		ClientsNA  bool        `json:"clients_na,omitempty"` // fail-closed: показать «н/д» вместо ложного 0
		LatencyMs  float64     `json:"latency_ms"`
		UptimePct  float64     `json:"uptime_pct"`
		Quality    float64     `json:"quality_score"`
		QualityAt  int64       `json:"quality_at"`
		TrafficDay int64       `json:"traffic_today_bytes"`
		Billing    billingView `json:"billing"`
		Expiry     int64       `json:"expiry"`
		Note       string      `json:"note"`
		Price      float64     `json:"price"`
		Capacity   int         `json:"capacity"`
		Enabled    bool        `json:"enabled"`
		XrayTunnel string      `json:"xray_tunnel"`
		AWGCascade bool        `json:"awg_cascade"`
	}
	var nv []nodeView
	awgNodes := s.awgCascadeNodeSet()
	nodeTraffic := s.store.AllTrafficPeriods("node")
	// последний сэмпл качества по ноде — UI показывает «15 с назад» / «устарело»
	qualityAt := map[string]int64{}
	if rows, err := s.store.DB().Query(`SELECT node_id, MAX(ts) FROM node_samples WHERE ts >= COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='cascade_health_since_v1'),0) GROUP BY node_id`); err == nil {
		for rows.Next() {
			var id string
			var ts int64
			if rows.Scan(&id, &ts) == nil {
				qualityAt[id] = ts
			}
		}
		rows.Close()
	}
	sample := s.onlineSample(r.Context())
	var online *int
	if sample != nil {
		n := len(sample)
		online = &n
	}
	cur, assignsErr := s.store.CurrentAssignments()
	assignsNA := assignsErr != nil
	if assignsNA {
		s.store.AddEvent("dashboard", "error", fmt.Sprintf("назначения не загружены: %v", assignsErr), "{}")
	}
	bs, err := s.store.BalancerSettingsChecked()
	if err != nil {
		http.Error(w, "настройки балансировщика недоступны", http.StatusInternalServerError)
		return
	}
	defaultCap := bs.DefaultCapacity
	var usage map[string]nodesapi.Usage
	if !assignsNA {
		usage = nodesapi.NodeUsage(allNodes, cur, sample, defaultCap)
	}
	for _, n := range allNodes {
		cap := n.Capacity
		if cap <= 0 {
			cap = defaultCap
		}
		v := nodeView{ProbeStatus: s.ctrl.ProbeStatus(n), SSHState: s.sshHistory.For(n), Billing: billingView{n.Billing, n.Billing.WarningReached(), n.Billing.Limited()}, ID: n.ID, Name: n.Name, Country: n.Country, Priority: n.Priority, Host: n.Host,
			Tunnel: n.Tunnel, XrayTunnel: n.Tunnel, Health: n.Health, ClientsNA: assignsNA,
			LatencyMs: n.LatencyMs, UptimePct: n.UptimePct, Quality: n.QualityScore, QualityAt: qualityAt[n.ID],
			Usage:      usage[n.ID],
			TrafficDay: nodeTraffic[n.ID].Today,
			Expiry:     n.Expiry, Note: n.Note, Price: n.Price, Capacity: cap, Enabled: n.Enabled}
		if awgNodes[n.ID] {
			v.Tunnel, v.AWGCascade = "awg", true
		}
		nv = append(nv, v)
	}
	events, _ := s.store.RecentEvents(8)
	var rxSec, txSec float64
	if sample, _ := s.store.LatestNetworkSample(time.Now().Unix()); sample != nil {
		rxSec, txSec = sample.Rx, sample.Tx
	}
	// реальный трафик за сегодня (дельта счётчиков из истории метрик)
	trafficToday := int64(0)
	if ms, err := s.store.MetricsSince(time.Now().Unix() - 86400); err == nil && len(ms) > 1 {
		trafficToday = systemapi.CounterDelta(ms, func(m store.MetricSample) int64 { return m.NetRx }) + systemapi.CounterDelta(ms, func(m store.MetricSample) int64 { return m.NetTx })
	}
	// KPI дашборда: клиенты, истекающие сроки, бэкап, протоколы, события за 24ч,
	// трафик за предыдущие сутки (для Δ ко вчера). Считаем здесь — UI не должен
	// склеивать несколько эндпоинтов и расходиться с сервером.
	clientsTotal, clientsExpiring := 0, 0
	var activityCounts activitySummary
	if cls, err := s.store.AllClients(); err == nil {
		now := time.Now().Unix()
		activityCounts = summarizeActivity(cls, s.activity.Snapshot(time.Now()))
		for _, c := range cls {
			clientsTotal++
			if c.Enabled && c.Expiry > 0 && c.Expiry > now && c.Expiry <= now+7*86400 {
				clientsExpiring++
			}
		}
	}
	protocolsCount := 0
	if ibs, err := s.store.AllInbounds(); err == nil {
		for _, ib := range ibs {
			if ib.Enabled && ib.Tag != "api-in" && ib.Tag != "api" {
				protocolsCount++
			}
		}
	}
	events24h := 0
	s.store.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE ts>=?`, time.Now().Unix()-86400).Scan(&events24h)
	trafficYesterday := int64(0)
	if ms, err := s.store.MetricsSince(time.Now().Unix() - 2*86400); err == nil {
		cut := time.Now().Unix() - 86400
		prev := []store.MetricSample{}
		for _, m := range ms {
			if m.Ts <= cut {
				prev = append(prev, m)
			}
		}
		trafficYesterday = systemapi.CounterDelta(prev, func(m store.MetricSample) int64 { return m.NetRx }) + systemapi.CounterDelta(prev, func(m store.MetricSample) int64 { return m.NetTx })
	}
	backupLast := int64(0)
	if s.backupMgr != nil {
		backupLast = s.backupMgr.LastVerified()
	}
	writeJSON(w, map[string]any{
		"cpu": cpu, "ram": hw.RAMUsedMB, "clients_online": online, "traffic_today": trafficToday,
		"net_rx_sec": rxSec, "net_tx_sec": txSec,
		"clients_total": clientsTotal, "clients_expiring_7d": clientsExpiring,
		"clients_active": activityCounts.Active, "clients_activity_known": activityCounts.Known, "clients_activity_unknown": activityCounts.Unknown,
		"traffic_yesterday": trafficYesterday, "backup_last": backupLast,
		"protocols_count": protocolsCount, "events_24h": events24h,
		"hardware": hw,
		"nodes":    nv, "events": events,
		"doctor":        s.doctorForRequest(r, s.doctorLast.Load()),
		"master_expiry": s.store.MasterExpiry(),
	})
}

func (s *Server) awgCascadeNodeSet() map[string]bool {
	out := map[string]bool{}
	for _, c := range s.store.EnabledAWGCascades() {
		out[c.NodeID] = true
	}
	return out
}

func (s *Server) allNodes() []store.Node {
	all, err := s.store.AllNodesFull()
	if err != nil {
		return nil
	}
	return all
}

func (s *Server) balancerView(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.AllNodesFull()
	if err != nil {
		http.Error(w, "ноды недоступны", http.StatusInternalServerError)
		return
	}
	byCountry := map[string][]store.Node{}
	for _, n := range all {
		byCountry[n.Country] = append(byCountry[n.Country], n)
	}
	type nview struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Priority int    `json:"priority"`
		nodesapi.Usage
		Health string `json:"health"`
	}
	type cview struct {
		Country string  `json:"country"`
		Alive   int     `json:"alive"`
		Total   int     `json:"total"`
		Nodes   []nview `json:"nodes"`
	}
	// Count current clients, not historical assignment rows. An unavailable
	// count must fail explicitly instead of presenting measured zero load.
	assigns, countErr := s.store.CurrentAssignments()
	if countErr != nil {
		http.Error(w, "назначения недоступны", http.StatusInternalServerError)
		return
	}
	bs, err := s.store.BalancerSettingsChecked()
	if err != nil {
		http.Error(w, "настройки балансировщика недоступны", http.StatusInternalServerError)
		return
	}
	online := s.onlineSample(r.Context())
	usage := nodesapi.NodeUsage(all, assigns, online, bs.DefaultCapacity)
	var countries []cview
	for c, ns := range byCountry {
		alive := 0
		var nvs []nview
		for _, n := range ns {
			if n.Enabled && n.Health == "alive" && !n.Billing.Limited() {
				alive++
			}
			nvs = append(nvs, nview{n.ID, n.Name, n.Priority, usage[n.ID], n.Health})
		}
		countries = append(countries, cview{c, alive, len(ns), nvs})
	}
	type aview struct {
		Email       string `json:"email"`
		Country     string `json:"country"`
		Node        string `json:"node"`
		NodeName    string `json:"node_name"`
		NodeCountry string `json:"node_country"`
		Status      string `json:"status"`
		Variant     bool   `json:"variant"` // явный country-вариант (второе устройство)
		Enabled     bool   `json:"enabled"`
	}
	var av []aview
	for _, a := range assigns {
		av = append(av, aview{a.Email, a.Country, a.NodeID, a.NodeName, a.NodeCountry, a.Status, a.Variant, a.Enabled})
	}
	if av == nil {
		av = []aview{}
	}
	var forecast map[string]string
	if online != nil && s.store.EffectiveRoutingMode(len(all) > 0) != "solo" {
		forecast = balancer.ForecastSnapshot(all, balancer.SnapshotLoads(all, assigns, online, bs.DefaultCapacity), bs)
	}
	writeJSON(w, map[string]any{"countries": countries, "assignments": av, "forecast": forecast})
}

func (s *Server) clients(w http.ResponseWriter, r *http.Request) {
	onlineUsers := map[string]bool{}
	if s.xray != nil {
		if users, err := s.xray.OnlineUsers(r.Context()); err == nil {
			for _, email := range users {
				onlineUsers[email] = true
			}
		}
	}
	// Read aggregates before opening client rows: the pool has one connection.
	ctx := r.Context()
	totals, err := s.store.AllTrafficTotalsContext(ctx, "client")
	if err != nil {
		http.Error(w, "clients unavailable", http.StatusServiceUnavailable)
		return
	}
	periods, err := s.store.AllTrafficPeriodsContext(ctx, "client")
	if err != nil {
		http.Error(w, "clients unavailable", http.StatusServiceUnavailable)
		return
	}
	rows, err := s.store.DB().QueryContext(ctx, `SELECT email,name,country,enabled,expiry,quota_bytes,used_bytes,ads_block,note,mtu,hwid_limit,ip_limit,`+store.IPControlSQL+`,
        (SELECT COUNT(*) FROM client_devices d WHERE d.email=clients.email)
        FROM clients ORDER BY email`)
	if err != nil {
		http.Error(w, "clients unavailable", http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	type cv struct {
		Email           string                `json:"email"`
		Name            string                `json:"name"`
		Country         string                `json:"country"`
		Online          bool                  `json:"online"`
		Activity        clientactivity.Status `json:"activity"`
		Enabled         bool                  `json:"enabled"`
		Expiry          int64                 `json:"expiry"`
		Quota           int64                 `json:"quota_bytes"`
		Used            int64                 `json:"used_bytes"`
		AdsBlock        int                   `json:"ads_block"`
		Note            string                `json:"note"`
		MTU             int                   `json:"mtu"` // Raw override; zero means inherit.
		DeviceCount     int                   `json:"device_count"`
		HWIDLimit       int                   `json:"hwid_limit"`
		IPLimit         int                   `json:"ip_limit"`
		IPControl       bool                  `json:"ip_control"`
		TrafficTotal    int64                 `json:"traffic_total_bytes"` // lifetime up+down
		TrafficUp       int64                 `json:"traffic_up_bytes"`
		TrafficDown     int64                 `json:"traffic_down_bytes"`
		TrafficLifetime bool                  `json:"traffic_lifetime"` // false = данные ещё не накопились (показан текущий счётчик)
		store.TrafficPeriods
	}
	var out []cv
	activity := s.activity.Snapshot(time.Now())
	for rows.Next() {
		var c cv
		var en int
		if err := rows.Scan(&c.Email, &c.Name, &c.Country, &en, &c.Expiry, &c.Quota, &c.Used, &c.AdsBlock, &c.Note, &c.MTU, &c.HWIDLimit, &c.IPLimit, &c.IPControl, &c.DeviceCount); err != nil {
			http.Error(w, "clients unavailable", http.StatusServiceUnavailable)
			return
		}
		c.Enabled = en == 1
		c.Online = onlineUsers[c.Email]
		c.Activity = activity.ForClient(c.Email, c.Enabled)
		if t, ok := totals[c.Email]; ok {
			c.TrafficTotal, c.TrafficUp, c.TrafficDown, c.TrafficLifetime = t.Total(), t.UpBytes, t.DownBytes, true
		} else {
			c.TrafficTotal = c.Used // накопитель ещё пуст — текущий доступный счётчик
		}
		c.TrafficPeriods = periods[c.Email] // zero если бакетов нет
		out = append(out, c)
	}
	if rows.Err() != nil {
		http.Error(w, "clients unavailable", http.StatusServiceUnavailable)
		return
	}
	if out == nil {
		out = []cv{}
	}
	writeJSON(w, out)
}

func (s *Server) nodes(w http.ResponseWriter, r *http.Request) {
	all := s.allNodes()
	totals := s.store.AllTrafficTotals("node")
	periods := s.store.AllTrafficPeriods("node")
	type nv struct {
		balancer.ProbeStatus
		nodesapi.SSHState
		ID              string  `json:"id"`
		Name            string  `json:"name"`
		Country         string  `json:"country"`
		Priority        int     `json:"priority"`
		Price           float64 `json:"price"`
		Host            string  `json:"host"`
		SSHPort         int     `json:"ssh_port"`
		SiteMigration   bool    `json:"site_migration,omitempty"`
		MTU             int     `json:"mtu"`
		Tunnel          string  `json:"tunnel"`
		XrayTunnel      string  `json:"xray_tunnel"`
		AWGCascade      bool    `json:"awg_cascade"`
		Health          string  `json:"health"`
		Capacity        int     `json:"capacity"`
		Enabled         bool    `json:"enabled"`
		Expiry          int64   `json:"expiry"`
		Note            string  `json:"note"`
		TrafficTotal    int64   `json:"traffic_total_bytes"` // lifetime up+down
		TrafficUp       int64   `json:"traffic_up_bytes"`
		TrafficDown     int64   `json:"traffic_down_bytes"`
		TrafficLifetime bool    `json:"traffic_lifetime"` // false = накопитель пуст, показан биллинг-счётчик периода
		store.TrafficPeriods
	}
	var out []nv
	awgMTUs := s.cascadeMTUs()
	for _, n := range all {
		p, awg := awgMTUs[n.ID]
		mtu := p.MTU
		if mtu == 0 {
			mtu = p.effectiveMTU(s.store, n.ID)
		}
		v := nv{ProbeStatus: s.ctrl.ProbeStatus(n), SSHState: s.sshHistory.For(n), ID: n.ID, Name: n.Name, Country: n.Country, Priority: n.Priority, Price: n.Price, Host: n.Host,
			SiteMigration: !awg && nodesapi.SiteMigrationAvailable(n),
			SSHPort:       n.SSHPort, MTU: mtu, Tunnel: n.Tunnel, XrayTunnel: n.Tunnel, Health: n.Health,
			Capacity: n.Capacity, Enabled: n.Enabled, Expiry: n.Expiry, Note: n.Note}
		if awg {
			v.Tunnel, v.AWGCascade = "awg", true
		}
		if t, ok := totals[n.ID]; ok {
			v.TrafficTotal, v.TrafficUp, v.TrafficDown, v.TrafficLifetime = t.Total(), t.UpBytes, t.DownBytes, true
		} else {
			v.TrafficTotal = s.store.GetNodeBilling(n.ID).UsedBytes // текущий доступный (за биллинг-период)
		}
		v.TrafficPeriods = periods[n.ID] // zero если бакетов нет
		out = append(out, v)
	}
	if out == nil {
		out = []nv{}
	}
	writeJSON(w, out)
}

// truthySetting — нормализация булева значения настройки ('1'/1/true/'true'/'on').
// GET может отдать не строку (число/bool) — строгое ==='1' сбрасывало expert-флаг.
func truthySetting(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x == 1
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true", "on", "yes":
			return true
		}
	}
	return false
}

func (s *Server) setSettings(w http.ResponseWriter, r *http.Request) {
	// map[string]any: значение может прийти строкой, числом или bool —
	// нормализуем expert_mode в канон '1'/'' (иначе GET-нормализация на фронте врёт).
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	for k, v := range body {
		// контракт UI — {key,value} (toggleExpert); допускаю и плоский {expert_mode:...}
		if k == "key" {
			if ks, ok := v.(string); ok && (ks == "locale" || ks == "theme" || ks == "expert_mode" || ks == "auto_rollback_enabled" || ks == "rollback_timeout_sec") {
				k = ks
				v = body["value"]
			} else {
				continue
			}
		}
		if k == "value" {
			continue
		}
		if k == "locale" || k == "theme" || k == "expert_mode" || k == "auto_rollback_enabled" || k == "rollback_timeout_sec" {
			val := ""
			if k == "expert_mode" {
				// expert_mode: ON → "1", OFF → "" (канонический off, как прежде)
				if truthySetting(v) {
					val = "1"
				}
			} else if k == "auto_rollback_enabled" {
				// RB-07: OFF сохраняется как "0" (не ""), чтобы GET отличал
				// явное выключение от отсутствия записи (default ON).
				if truthySetting(v) {
					val = "1"
				} else {
					val = "0"
				}
			} else if k == "rollback_timeout_sec" {
				switch x := v.(type) {
				case string:
					val = strings.TrimSpace(x)
				case float64:
					val = strconv.Itoa(int(x))
				default:
					continue
				}
				// SEC: только целое 1..600, иначе отбрасываем.
				if n, err := strconv.Atoi(val); err != nil || n < 1 || n > 600 {
					continue
				}
			} else if str, ok := v.(string); ok {
				val = str
			} else {
				continue // locale/theme — только строки
			}
			if err := s.store.SetSetting(k, val); err != nil {
				http.Error(w, "settings not saved", http.StatusInternalServerError)
				return
			}
		}
	}
	writeJSON(w, map[string]string{"ok": "true"})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		http.Error(w, "key required", 400)
		return
	}
	if strings.HasPrefix(key, "exit_dns_") || key == coverSetting || key == "backup_protection" || key == "tg_token" || key == "webhook_url" || key == "webhook_secret" {
		http.NotFound(w, r)
		return
	}
	val, err := s.store.GetSettingChecked(key, "")
	if err != nil {
		http.Error(w, "settings unavailable", http.StatusServiceUnavailable)
		return
	}
	// RB-07: normalize auto_rollback_enabled — default ON when unset ("").
	// Backend rollbackSettings() treats unset as ON; GET must return the same
	// effective value so the UI toggle matches the backend.
	if key == panelupdate.SettingAutoRollbackEnabled {
		if val == "" {
			val = "1" // default ON (no setting stored)
		}
		if truthySetting(val) {
			val = "1"
		} else {
			val = "0"
		}
	}
	writeJSON(w, map[string]string{"key": key, "value": val})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	xrayOK := false
	if s.xray != nil {
		if _, err := s.xray.ListRules(r.Context()); err == nil {
			xrayOK = true
		}
	}
	info := panelupdate.CurrentBuild()
	writeJSON(w, map[string]any{"panel": "ok", "xray_grpc": xrayOK, "version": s.version, "domain": s.domain, "channel": info.Channel, "commit": info.Commit, "dirty": info.Dirty})
}
