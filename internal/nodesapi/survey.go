package nodesapi

// survey.go — опрос транспортов каскада ноды (шаг B2): каждый кандидат
// применяется на оба конца, меряется полный путь мастер→нода→интернет, затем
// артефакты убираются, а в конце восстанавливается ОРИГИНАЛЬНЫЙ транспорт
// точными ключами из tunnel_cfg. Xray, реестр survey-правил и состояние
// AWG-каскадов приходят через Deps.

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
	Original   string         `json:"original_transport"`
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
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host, health, tr, tunnelCfg string
	var port int
	if err := a.Store.DB().QueryRow(`SELECT host,port,health,tunnel,tunnel_cfg FROM nodes WHERE id=?`, req.ID).Scan(&host, &port, &health, &tr, &tunnelCfg); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if health == "down" {
		http.Error(w, "нода down — survey невозможен (сначала восстановите ноду)", http.StatusConflict)
		return
	}
	if tr == "" {
		http.Error(w, "нода без xray-каскада — survey транспортов неприменим", 400)
		return
	}
	if a.XrayAvailable != nil && !a.XrayAvailable() {
		http.Error(w, "xray gRPC недоступен на мастере", http.StatusServiceUnavailable)
		return
	}
	surveyMu.Lock()
	if j := surveyJobs[req.ID]; j != nil && j.Running {
		surveyMu.Unlock()
		http.Error(w, "survey этой ноды уже запущен", http.StatusConflict)
		return
	}
	report := &SurveyReport{NodeID: req.ID, StartedAt: time.Now().Unix(), Running: true,
		Progress: "0/" + strconv.Itoa(len(SurveyCandidates)), Original: tr, Results: []SurveyResult{}}
	surveyJobs[req.ID] = report
	surveyMu.Unlock()
	a.Store.AddEvent("node_survey", "info", fmt.Sprintf("нода %s: survey транспортов запущен (%d кандидатов, оригинал %s)", req.ID, len(SurveyCandidates), tr), fmt.Sprintf(`{"node":%q}`, req.ID))
	go a.runSurvey(req.ID, host, port, tr, tunnelCfg, report)
	httpx.WriteJSON(w, map[string]any{"started": true, "id": req.ID, "total": len(SurveyCandidates)})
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
				httpx.WriteJSON(w, rep)
				return
			}
		}
		httpx.WriteJSON(w, map[string]any{"running": false, "done": false, "results": []SurveyResult{}})
		return
	}
	httpx.WriteJSON(w, snapshot)
}

func (a *API) runSurvey(nodeID, host string, port int, origTr, origTunnelCfg string, report *SurveyReport) {
	// финализация: отчёт в settings + событие (даже при панике)
	defer func() {
		if rec := recover(); rec != nil {
			surveyMu.Lock()
			report.Error = fmt.Sprintf("panic: %v", rec)
			report.Running = false
			report.Done = true
			surveyMu.Unlock()
			a.Store.AddEvent("node_survey", "error", fmt.Sprintf("нода %s: survey panic: %v", nodeID, rec), fmt.Sprintf(`{"node":%q}`, nodeID))
		}
		surveyMu.Lock()
		report.FinishedAt = time.Now().Unix()
		report.Running = false
		report.Done = true
		report.Best = BestTransport(report.Results)
		b := httpx.MarshalLogged(report)
		surveyMu.Unlock()
		a.Store.SetSetting("survey_"+nodeID, string(b))
		a.Store.AddEvent("node_survey", "ok", fmt.Sprintf("нода %s: survey завершён (лучший: %s, восстановлен: %v)", nodeID, report.Best, report.Restored), fmt.Sprintf(`{"node":%q}`, nodeID))
	}()

	// оригинальные параметры — ОДИН раз, точные ключи из tunnel_cfg (без перегенерации)
	origParams := a.paramsFromCfg(origTr, host, port, origTunnelCfg)
	origParams.MTU = a.Store.NodeMTU(nodeID)
	origLastGood := a.Store.NodeLastGoodCfg(nodeID)
	// AWG-каскад ноды до survey (если был — восстановим после, не потеряем)
	awgWasRunning, awgPort := a.awgState(nodeID)

	restoreOriginal := func() bool {
		if origTr == "awg" {
			// оригинал — AWG-каскад: xray-конфиг ноды вернём из last_good (если был),
			// outbound мастера восстановит startAWGCascade (SOCKS). applyTunnelBothEnds
			// для "awg" неприменим (это не xray-транспорт).
			if origLastGood != "" {
				a.DeliverNodeConfig(nodeID, host, origLastGood)
				a.Store.SetNodeLastGoodCfg(nodeID, origLastGood)
			}
			// restore-путь: ошибка записи логируется, но восстановление продолжается
			// (AWG-каскад ниже поднимается отдельно; итог restore уже покрыт событием).
			_ = a.exec(`UPDATE nodes SET tunnel=?, tunnel_cfg=? WHERE id=?`, origTr, origTunnelCfg, nodeID)
			if e := a.startAWG(nodeID, host, awgPort); e != nil {
				a.Store.AddEvent("survey_restore_failed", "error", fmt.Sprintf("нода %s: AWG-каскад не восстановлен: %v", nodeID, e), fmt.Sprintf(`{"node":%q}`, nodeID))
				return false
			}
			a.Store.AddEvent("node_survey", "ok", fmt.Sprintf("нода %s: оригинальный AWG-каскад восстановлен", nodeID), fmt.Sprintf(`{"node":%q}`, nodeID))
			return true
		}
		// xray-транспорт оригинала: точные uuid/sni/ключи из сохранённого tunnel_cfg
		err := a.applyBothEnds(nodeID, host, origParams)
		if err == nil {
			_ = a.exec(`UPDATE nodes SET tunnel=?, tunnel_cfg=? WHERE id=?`, origTr, origTunnelCfg, nodeID)
			nodeProto := "tcp"
			if origParams.Transport == tunnel.Hysteria2 {
				nodeProto = "udp"
			}
			a.SSH(host, fmt.Sprintf("ufw allow %d/%s comment 'XKIT:node-tunnel' >/dev/null 2>&1; echo OK", port, nodeProto))
			a.syncFirewall()
		} else {
			// retry once (директива: restore обязателен)
			time.Sleep(2 * time.Second) // осознанная пауза перед retry restore (см. Q-3)
			err = a.applyBothEnds(nodeID, host, origParams)
			if err == nil {
				_ = a.exec(`UPDATE nodes SET tunnel=?, tunnel_cfg=? WHERE id=?`, origTr, origTunnelCfg, nodeID)
			}
		}
		if err != nil {
			a.Store.AddEvent("survey_restore_failed", "error", fmt.Sprintf("нода %s: НЕ восстановлен оригинальный транспорт %s: %v", nodeID, origTr, err), fmt.Sprintf(`{"node":%q}`, nodeID))
			return false
		}
		// AWG-каскад был запущен до survey — переподнять (оригинал мог быть awg)
		if awgWasRunning {
			if e := a.startAWG(nodeID, host, awgPort); e != nil {
				a.Store.AddEvent("node_survey", "warn", fmt.Sprintf("нода %s: AWG-каскад не восстановлен: %v", nodeID, e), fmt.Sprintf(`{"node":%q}`, nodeID))
			}
		}
		a.Store.AddEvent("node_survey", "ok", fmt.Sprintf("нода %s: оригинальный транспорт %s восстановлен", nodeID, origTr), fmt.Sprintf(`{"node":%q}`, nodeID))
		return true
	}
	// defer-гарантия: restore даже если кандидаты упали/паника выше
	defer func() {
		surveyMu.Lock()
		report.Progress = "restore"
		surveyMu.Unlock()
		ok := restoreOriginal()
		surveyMu.Lock()
		report.Restored = ok
		surveyMu.Unlock()
	}()

	for i, cand := range SurveyCandidates {
		surveyMu.Lock()
		report.Progress = fmt.Sprintf("%d/%d %s", i, len(SurveyCandidates), cand)
		surveyMu.Unlock()
		res := a.surveyOneCandidate(nodeID, host, port, cand)
		surveyMu.Lock()
		report.Results = append(report.Results, res)
		surveyMu.Unlock()
	}
}

func (a *API) surveyOneCandidate(nodeID, host string, port int, cand string) SurveyResult {
	res := SurveyResult{Transport: cand}
	if cand == "awg" {
		a.surveyAWGCandidate(nodeID, host, &res)
		return res
	}
	// 1) применить транспорт-кандидат на ОБА конца (тот же код-путь что ручная смена)
	if err := a.ApplyTransport(nodeID, tunnel.Transport(cand)); err != nil {
		res.Error = "apply: " + err.Error()
		return res
	}
	// 2) бенч полного пути + cleanup (defer — даже при ошибке)
	benchPort, cleanupBench, err := a.StartBenchServer(host)
	if err != nil {
		res.Error = "bench server: " + err.Error()
		return res
	}
	defer cleanupBench()
	a.measureThroughTunnel(nodeID, host, benchPort, &res)
	return res
}

func (a *API) surveyAWGCandidate(nodeID, host string, res *SurveyResult) {
	socksPort, running := a.AWGSocksPort(nodeID)
	if !running {
		// временный каскад: стартуем, меряем, затем ПОЛНАЯ уборка (defer)
		if err := a.startAWG(nodeID, host, 0); err != nil {
			res.Error = "awg cascade: " + err.Error()
			// startAWG мог частично подняться — гарантированная уборка
			a.StopAWGAndRestore(nodeID)
			return
		}
		defer a.StopAWGAndRestore(nodeID)
		socksPort, running = a.AWGSocksPort(nodeID)
		if !running || socksPort == 0 {
			res.Error = "awg cascade: socks не поднялся"
			return
		}
	}
	// бенч-сервер на ноде + замер через SOCKS каскада (полный путь мастер→AWG→нода→интернет)
	benchPort, cleanupBench, err := a.StartBenchServer(host)
	if err != nil {
		res.Error = "bench server: " + err.Error()
		return
	}
	defer cleanupBench()
	a.MeasureViaSOCKS(host, benchPort, socksPort, res)
}

func (a *API) measureThroughTunnel(nodeID, host string, benchPort int, res *SurveyResult) {
	localPort, err := FreeTCPPort()
	if err != nil {
		res.Error = "local port: " + err.Error()
		return
	}
	tag := fmt.Sprintf("survey-%s-%d", nodeID, localPort)
	ruleTag := "survey:" + tag
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// cleanup мастера — defer (даже при ошибке AddRule/curl/таймауте)
	cleanupMaster := func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer ccancel()
		// A-13: снимаем регистрацию survey-правила из реестра — иначе
		// MergeSurveyRules будет вечно подставлять удалённое правило.
		a.UnregisterSurveyRule(ruleTag)
		a.XrayLockRules()
		a.XrayRemoveUserRule(cctx, ruleTag)
		a.XrayUnlockRules()
		a.XrayRemoveInbound(cctx, tag)
	}
	defer cleanupMaster()
	// 1) временный dokodemo-door inbound (target = публичный адрес ноды:benchPort)
	ibJSON := fmt.Sprintf(`{"tag":%q,"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":%q,"port":%d,"network":"tcp"}}`, tag, localPort, host, benchPort)
	if err := a.XrayAddInbound(ctx, ibJSON); err != nil {
		res.Error = "AddInbound: " + err.Error()
		return
	}
	// 2) routing-правило ПЕРЕД catch-all (УРОК: append → после catch-all → мертво).
	// Снапшот routing из config.json (RU-direct geo + per-user + catch-all + балансировщики),
	// вставляем survey-правило перед первым catch-all (port 0-65535 без ruleTag/user).
	if err := a.InsertSurveyRule(ctx, ruleTag, tag, nodeID); err != nil {
		res.Error = "routing rule: " + err.Error()
		return
	}
	// 3) curl через локальный вход: RTT (starttransfer−connect) + скорость 16 MiB
	a.CurlBench(fmt.Sprintf("http://127.0.0.1:%d/payload.bin", localPort), "", res)
}
