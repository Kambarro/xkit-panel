package nodesapi

// A comparison owns disposable processes only. Applying a transport is a separate action.
import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// SurveyRunning — идёт ли survey этой ноды (guard для смены транспорта и повтора).
func SurveyRunning(nodeID string) bool {
	surveyMu.Lock()
	defer surveyMu.Unlock()
	j := surveyJobs[nodeID]
	return j != nil && j.Running
}

// surveyCandidates — все транспорты каскада для опроса. grpc-tls исключён (deprecated).
var SurveyCandidates = []string{"tcp-reality", "xhttp-reality", "ws-tls", "hysteria2", "awg"}

// SurveyReport — отчёт survey ноды (хранится в settings survey_<nodeID> + память).
type SurveyReport struct {
	NodeID     string         `json:"node_id"`
	StartedAt  int64          `json:"started_at"`
	FinishedAt int64          `json:"finished_at,omitempty"`
	Running    bool           `json:"running"`
	Done       bool           `json:"done"`
	Progress   string         `json:"progress"`
	Results    []SurveyResult `json:"results"`
	Best       string         `json:"best,omitempty"`
	BestFamily string         `json:"best_family,omitempty"`
	Paths      NodePaths      `json:"paths"`
	Original   string         `json:"original_transport"`
	Isolated   bool           `json:"isolated"`
	Restored   bool           `json:"restored"`
	Error      string         `json:"error,omitempty"`
	ErrorCode  string         `json:"error_code,omitempty"`
}

var (
	surveyMu   sync.Mutex
	surveyJobs = map[string]*SurveyReport{} // nodeID → отчёт (живой job или последний)
)

type surveyTarget struct {
	id, host, transport, config string
	ssh, port                   int
	enabled                     bool
}

// Only a confirmed installation may be managed during a VPN outage.
func nodeInstallationReady(health, config string) bool {
	return health != "provisioning" && (health != "down" || strings.HasPrefix(strings.TrimSpace(config), "{") && json.Valid([]byte(config)))
}

func readSurveyTarget(ctx context.Context, db sshPortDB, id string) (surveyTarget, error) {
	n := surveyTarget{id: id}
	var health string
	var unique bool
	err := db.QueryRowContext(ctx, `SELECT host,ssh_port,port,tunnel,tunnel_cfg,enabled,health,
		(SELECT count(*) FROM nodes WHERE host=n.host COLLATE NOCASE)=1
		FROM nodes n WHERE id=? AND NOT EXISTS
		(SELECT 1 FROM settings WHERE key=? AND (value IS NULL OR value<>''))`, id, sitePendingPrefix+id).Scan(&n.host, &n.ssh, &n.port, &n.transport, &n.config, &n.enabled, &health, &unique)
	if err == sql.ErrNoRows {
		return n, err
	}
	if err != nil || !unique || n.ssh < 1 || n.ssh > 65535 || (net.ParseIP(n.host) == nil && !camoDomainOK(n.host)) {
		return n, errors.New("неоднозначный адрес управления или неверный порт SSH")
	}
	// The installer saves tunnel_cfg only after attaching the master outbound.
	if !nodeInstallationReady(health, n.config) {
		return n, errors.New("установка ноды не подтверждена")
	}
	return n, nil
}

const (
	surveySSH              = "ssh_unavailable"
	surveyComponents       = "components_unavailable"
	surveyFamilyComponents = "family_components_unavailable"
	surveyChanged          = "node_changed"
	surveyUnsafe           = "no_safe_probe"
)

var surveyMessages = map[string]string{
	surveySSH:              "Не удалось подключиться к ноде по SSH. Проверьте доступ и сохранённый ключ.",
	surveyComponents:       "Недоступны компоненты сравнения. Проверьте Xray на мастере и ноде, Python 3 и сетевые утилиты на ноде.",
	surveyFamilyComponents: "Недоступны компоненты проверки этого семейства адресов",
	surveyChanged:          "Параметры ноды изменились. Повторите сравнение.",
	surveyUnsafe:           "Нет безопасной пары адресов или временного порта для проверки.",
}

// Like startEnabledTarget, pin the row through Start, never through Wait.
// A configured but disabled node must stay disabled throughout diagnostics.
func (a *API) startSurveySSH(ctx context.Context, n surveyTarget, start func() error) string {
	db := a.Store.DB()
	if db.Stats().MaxOpenConnections != 1 {
		return surveyChanged
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return surveyChanged
	}
	defer conn.Close()
	if current, err := readSurveyTarget(ctx, conn, n.id); err != nil || current != n {
		return surveyChanged
	}
	if start() != nil {
		return surveySSH
	}
	return ""
}

// The address screen tolerates missing inventory for IPv4 NAT. A comparison
// requires an authenticated reply and the helper prerequisites, in one trip.
const surveyInventory = `test -f /usr/local/bin/xray && test -x /usr/local/bin/xray &&
python3 -c 'import ctypes, fcntl, http.server, ipaddress, secrets' &&
(command -v iptables || command -v ip6tables) >/dev/null || exit 78
` + nodeInventory + ` || exit 78`

func (a *API) surveyPaths(ctx context.Context, n surveyTarget) (NodePaths, string) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := nodeCommand(ctx, n.host, n.ssh, "", surveyInventory)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if code := a.startSurveySSH(ctx, n, cmd.Start); code != "" {
		return NodePaths{}, code
	}
	if err := cmd.Wait(); err != nil {
		if cmd.ProcessState.ExitCode() == 78 || cmd.ProcessState.ExitCode() == 127 {
			return NodePaths{}, surveyComponents
		}
		return NodePaths{}, surveySSH
	}
	if current, err := readSurveyTarget(ctx, a.Store.DB(), n.id); err != nil || current != n {
		return NodePaths{}, surveyChanged
	}
	raw := out.String()
	if _, _, ok := sshEndpoints(raw, n.ssh); !ok {
		return NodePaths{}, surveySSH
	}
	v4, v6, known := nodeIPs(raw)
	if _, err := exec.LookPath("/usr/local/bin/xray"); err != nil || !known {
		return NodePaths{}, surveyComponents
	}
	return inventoryPaths(ctx, n.host, v4, v6, true), ""
}

func (a *API) SurveyStart(w http.ResponseWriter, r *http.Request) {
	a.SurveyStartGuarded(w, r, nil)
}

// SurveyStartGuarded reserves the HTTP layer's per-node apply slot until cleanup.
func (a *API) SurveyStartGuarded(w http.ResponseWriter, r *http.Request, reserve func(string) func()) {
	var req struct {
		ID     string `json:"id"`
		Family string `json:"family"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	// Older clients requested a single IPv4 comparison.
	if req.Family == "" {
		req.Family = "ipv4"
	}
	if req.Family != "both" && req.Family != "ipv4" && req.Family != "ipv6" {
		http.Error(w, "Неизвестное семейство адресов", 400)
		return
	}
	run, limit, status, msg := a.prepareSurvey(r.Context(), req.ID, req.Family, reserve, nil)
	if run == nil {
		http.Error(w, msg, status)
		return
	}
	go run(context.Background())
	httpx.WriteJSON(w, map[string]any{"started": true, "id": req.ID, "total": limit})
}

func (n surveyTarget) matches(want store.Node) bool {
	return n.id == want.ID && n.host == want.Host && n.ssh == want.SSHPort && n.transport == want.Tunnel && n.config == want.TunnelCfg && n.port == want.Port && n.enabled == want.Enabled
}

// Return only the report of this invocation, never an old persisted result.
func (a *API) Compare(ctx context.Context, n store.Node, reserve func(string) func()) SurveyReport {
	run, _, _, msg := a.prepareSurvey(ctx, n.ID, "both", reserve, &n)
	if run == nil {
		return SurveyReport{Error: msg}
	}
	return run(ctx)
}

func (a *API) prepareSurvey(ctx context.Context, id, family string, reserve func(string) func(), expected *store.Node) (func(context.Context) SurveyReport, int, int, string) {
	releaseNode, err := a.LockNodeChange(id)
	if err != nil {
		return nil, 0, http.StatusConflict, err.Error()
	}
	var releaseApply func()
	unlock := func() {
		releaseNode()
		if releaseApply != nil {
			releaseApply()
		}
	}
	started := false
	defer func() {
		if !started {
			unlock()
		}
	}()
	n, err := readSurveyTarget(ctx, a.Store.DB(), id)
	if err == sql.ErrNoRows {
		return nil, 0, 404, "нода не найдена"
	}
	if err != nil {
		return nil, 0, http.StatusConflict, err.Error()
	}
	if expected != nil && !n.matches(*expected) {
		return nil, 0, 409, surveyMessages[surveyChanged]
	}
	if n.transport == "" || n.port < 1 || n.port > 65535 {
		return nil, 0, 400, "для сравнения необходим настроенный туннель"
	}
	if reserve != nil {
		releaseApply = reserve(id)
		if releaseApply == nil {
			return nil, 0, http.StatusConflict, "применение для этой ноды уже идёт — дождитесь завершения"
		}
	}
	surveyMu.Lock()
	// Serialize across nodes too: avoid competing measurements on the same master.
	for _, j := range surveyJobs {
		if j.Running {
			surveyMu.Unlock()
			return nil, 0, http.StatusConflict, "уже идёт сравнение транспортов"
		}
	}
	limit := len(SurveyCandidates)
	if family == "both" {
		limit *= 2
	}
	report := &SurveyReport{NodeID: id, Isolated: true, StartedAt: time.Now().Unix(), Running: true,
		Progress: "0/" + strconv.Itoa(limit), Original: n.transport, Results: []SurveyResult{}}
	surveyJobs[id] = report
	surveyMu.Unlock()
	a.Store.AddEvent("node_survey", "info", fmt.Sprintf("нода %s: начато сравнение транспортов (до %d вариантов, текущий: %s)", id, limit, n.transport), fmt.Sprintf(`{"node":%q}`, id))
	started = true
	return func(parent context.Context) SurveyReport {
		a.runSurvey(parent, n, family, report, unlock)
		return *report
	}, limit, 0, ""
}

func (a *API) SurveyStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	surveyMu.Lock()
	j := surveyJobs[id]
	var snapshot *SurveyReport
	if j != nil {
		cp := *j
		cp.Results = append([]SurveyResult{}, j.Results...)
		snapshot = &cp
	}
	surveyMu.Unlock()
	if snapshot == nil {
		// после рестарта панели — последний отчёт из settings
		if raw := a.Store.GetSetting("survey_"+id, ""); raw != "" {
			var rep SurveyReport
			if httpx.UnmarshalLogged([]byte(raw), &rep) == nil {
				rep.Running = false
				a.recommendSurvey(id, &rep)
				httpx.WriteJSON(w, rep)
				return
			}
		}
		httpx.WriteJSON(w, map[string]any{"running": false, "done": false, "results": []SurveyResult{}})
		return
	}
	a.recommendSurvey(id, snapshot)
	httpx.WriteJSON(w, snapshot)
}

// Ranking cannot imply consent to move HTTPS or change the working port.
// This also filters cached reports without SSH on every poll. The plan checks
// live listeners, credentials and UFW separately, before any confirmation.
func (a *API) recommendSurvey(id string, r *SurveyReport) {
	r.Best, r.BestFamily = "", ""
	if !r.Isolated || !r.Done || r.Running || r.Error != "" || r.NodeID != id || SiteMigrationPending(a.Store, id) {
		return
	}
	n, err := a.camoNode(context.Background(), id)
	if err != nil {
		return
	}
	old := n.port
	if usesUDP(n.transport) {
		old = 0
	}
	var options []SurveyResult
	for _, m := range r.Results {
		tr := tunnel.Transport(m.Transport)
		if tr.PortProtocol() == "" || tr == "awg" || n.port == n.ssh || n.port == 80 || a.protectWebPorts(id, n.host, old, n.port, tr) != nil {
			continue
		}
		options = append(options, m)
	}
	best := bestMeasurement(options)
	r.Best, r.BestFamily = best.Transport, best.Family
}

func selectedFamilies(family string, paths NodePaths) []string {
	if family != "both" {
		return []string{family}
	}
	var families []string
	for _, key := range []string{"ipv4", "ipv6"} {
		if state := paths.path(key).State; state == "ready" || state == "verified" {
			families = append(families, key)
		}
	}
	return families
}

func (a *API) runSurvey(parent context.Context, n surveyTarget, family string, report *SurveyReport, unlock func()) {
	id := n.id
	defer func() {
		failed := recover() != nil
		// Do not hold the global job mutex during SQLite reads.
		surveyMu.Lock()
		final := *report
		surveyMu.Unlock()
		final.FinishedAt = time.Now().Unix()
		final.Done, final.Running = true, false
		if failed || parent.Err() != nil {
			final.Error = "Проверка прервана"
		}
		defer func() {
			surveyMu.Lock()
			unlock()
			*report = final
			surveyMu.Unlock()
		}()
		if current, err := readSurveyTarget(context.Background(), a.Store.DB(), id); err != nil || current != n {
			final.ErrorCode, final.Error = surveyChanged, surveyMessages[surveyChanged]
		}
		a.recommendSurvey(id, &final)
		data := httpx.MarshalLogged(final)
		best := final.Best
		a.Store.SetSetting("survey_"+id, string(data))
		status, msg := "ok", "самый быстрый без переноса порта: "+best+" / "+map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[final.BestFamily]
		if final.Error != "" {
			status, msg = "error", final.Error
		} else if best == "" {
			status, msg = "error", "нет успешных замеров"
			if bestMeasurement(final.Results).Transport != "" {
				status, msg = "warn", "для смены требуется отдельная проверка порта"
			}
		}
		a.Store.AddEvent("node_survey", status, fmt.Sprintf("нода %s: сравнение завершено, %s", id, msg), fmt.Sprintf(`{"node":%q}`, id))
	}()
	ctx, cancel := context.WithTimeout(parent, 8*time.Minute)
	defer cancel()
	paths, code := a.surveyPaths(ctx, n)
	families := selectedFamilies(family, paths)
	total := len(families) * len(SurveyCandidates)
	surveyMu.Lock()
	report.Paths = paths
	if code == "" && (total == 0 || family != "both" && paths.path(family).State != "ready") {
		code = surveyUnsafe
	}
	if total == 0 {
		report.ErrorCode, report.Error = code, surveyMessages[code]
		report.Progress = "0/0"
	}
	surveyMu.Unlock()
	for _, key := range families {
		path := paths.path(key)
		familyCode := code
		for _, cand := range SurveyCandidates {
			if ctx.Err() != nil {
				surveyMu.Lock()
				report.Error = "Истекло время проверки"
				surveyMu.Unlock()
				return
			}
			surveyMu.Lock()
			report.Progress = fmt.Sprintf("%d/%d %s %s", len(report.Results), total, cand, key)
			surveyMu.Unlock()
			res := SurveyResult{Transport: cand, Skipped: true, Error: surveyMessages[familyCode]}
			if familyCode == "" {
				res, familyCode = a.runPathProbe(ctx, n, cand, path.Master, path.Node, false)
				if familyCode != surveyFamilyComponents {
					code = familyCode
				}
			}
			res.Family = key
			surveyMu.Lock()
			if code != "" {
				report.ErrorCode, report.Error = code, surveyMessages[code]
			}
			report.Results = append(report.Results, res)
			report.Progress = fmt.Sprintf("%d/%d", len(report.Results), total)
			surveyMu.Unlock()
		}
	}
}
