package nodesapi

// A comparison owns disposable processes only. Applying a transport is a separate action.
import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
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
}

var (
	surveyMu   sync.Mutex
	surveyJobs = map[string]*SurveyReport{} // nodeID → отчёт (живой job или последний)
)

// AUDIT-5d: surveyRunning удалён — полный дубль SurveyRunning (staticcheck U1000).

func (a *API) SurveyStart(w http.ResponseWriter, r *http.Request) {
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
	var host, health, tr string
	var port int
	if err := a.Store.DB().QueryRow(`SELECT host,port,health,tunnel FROM nodes WHERE id=?`, req.ID).Scan(&host, &port, &health, &tr); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if health == "down" {
		http.Error(w, "нода недоступна — сначала восстановите соединение", http.StatusConflict)
		return
	}
	if tr == "" {
		http.Error(w, "для сравнения необходим настроенный туннель", 400)
		return
	}
	surveyMu.Lock()
	// Serialize across nodes too: avoid competing measurements on the same master.
	for _, j := range surveyJobs {
		if j.Running {
			surveyMu.Unlock()
			http.Error(w, "уже идёт сравнение транспортов", http.StatusConflict)
			return
		}
	}
	limit := len(SurveyCandidates)
	if req.Family == "both" {
		limit *= 2
	}
	report := &SurveyReport{NodeID: req.ID, Isolated: true, StartedAt: time.Now().Unix(), Running: true,
		Progress: "0/" + strconv.Itoa(limit), Original: tr, Results: []SurveyResult{}}
	surveyJobs[req.ID] = report
	surveyMu.Unlock()
	a.Store.AddEvent("node_survey", "info", fmt.Sprintf("нода %s: начато сравнение транспортов (до %d вариантов, текущий: %s)", req.ID, limit, tr), fmt.Sprintf(`{"node":%q}`, req.ID))
	go a.runSurvey(req.ID, host, port, req.Family, report)
	httpx.WriteJSON(w, map[string]any{"started": true, "id": req.ID, "total": limit})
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

func (a *API) runSurvey(id, host string, workingPort int, family string, report *SurveyReport) {
	defer func() {
		failed := recover() != nil
		// Do not hold the global job mutex during SQLite reads.
		surveyMu.Lock()
		final := *report
		surveyMu.Unlock()
		final.FinishedAt = time.Now().Unix()
		final.Done, final.Running = true, false
		if failed {
			final.Error = "Проверка прервана"
		}
		a.recommendSurvey(id, &final)
		data := httpx.MarshalLogged(final)
		best := final.Best
		surveyMu.Lock()
		*report = final
		surveyMu.Unlock()
		a.Store.SetSetting("survey_"+id, string(data))
		status, msg := "ok", "самый быстрый без переноса порта: "+best+" / "+map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[final.BestFamily]
		if best == "" {
			status, msg = "error", "нет успешных замеров"
			if bestMeasurement(final.Results).Transport != "" {
				status, msg = "warn", "для смены требуется отдельная проверка порта"
			}
		}
		a.Store.AddEvent("node_survey", status, fmt.Sprintf("нода %s: сравнение завершено, %s", id, msg), fmt.Sprintf(`{"node":%q}`, id))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	paths := a.discoverPaths(ctx, host)
	families := selectedFamilies(family, paths)
	total := len(families) * len(SurveyCandidates)
	surveyMu.Lock()
	report.Paths = paths
	if total == 0 {
		report.Progress = "0/0"
		report.Error = "Нет доступной пары адресов мастера и ноды"
	}
	surveyMu.Unlock()
	for _, key := range families {
		path := paths.path(key)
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
			res := SurveyResult{Transport: cand, Skipped: true, Error: "Нет проверяемой пары адресов"}
			if path.State == "ready" {
				res = a.probePath(ctx, id, host, workingPort, cand, path.Master, path.Node)
			}
			res.Family = key
			surveyMu.Lock()
			report.Results = append(report.Results, res)
			report.Progress = fmt.Sprintf("%d/%d", len(report.Results), total)
			surveyMu.Unlock()
		}
	}
}
