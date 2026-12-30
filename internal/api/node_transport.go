package api

// node_transport.go — HTTP/доменный мост смены каскадного транспорта ноды.
// Логика (apply на оба конца, откат, job) — в internal/nodesapi/transport.go
// (этап 1.4, шаг 2.7).
//
// POST /api/nodes/transport {id, transport} — 202 + job_id (смена 60–90с).

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func (s *Server) transportSwitch() *nodesapi.TransportSwitch {
	return &nodesapi.TransportSwitch{
		API:           s.nodesAPI(),
		ReadLocked:    func() ([]byte, error) { return os.ReadFile(masterConfigPath) },
		RestoreLocked: s.restoreOutboundLocked,
		Restart:       s.restartSwitchMaster,
		RollbackCandidate: func(ctx context.Context, id string, file map[string]any, plan tunnel.Params, digest string) (bool, error) {
			if s.xray == nil {
				return false, errors.New("Xray мастера недоступен")
			}
			check, stop := context.WithTimeout(ctx, 4*time.Second)
			defer stop()
			return s.xray.CascadeRollbackCandidate(check, id, file, plan, digest)
		},
		Live: func(ctx context.Context, id string, ob map[string]any) bool {
			if s.xray == nil {
				return false
			}
			check, stop := context.WithTimeout(ctx, 4*time.Second)
			defer stop()
			ok, e := s.xray.CascadeMatches(check, id, ob, false)
			return e == nil && ok
		},
	}
}

// Recovery may start with the old file already restored but the replacement
// still running. Reconnect before trusting a readback from the live handler.
func (s *Server) restartSwitchMaster(ctx context.Context) error {
	failed := errors.New("не подтверждено восстановление Xray мастера")
	if s.xray == nil || exec.CommandContext(ctx, "systemctl", "restart", "xray").Run() != nil {
		return failed
	}
	for i := 0; i < 5; i++ {
		select {
		case <-ctx.Done():
			return failed
		case <-time.After(300 * time.Millisecond):
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 8*time.Second {
			return failed
		}
		if reconnectXray(s.xray) == nil {
			if s.ctrl != nil {
				s.ctrl.SyncRulesNow(ctx)
				// At startup main restores inbounds after installing the controller.
				go s.RestoreInbounds()
			}
			return ctx.Err()
		}
	}
	return failed
}

func (s *Server) RecoverTransportSwitches(ctx context.Context, dbPath string) error {
	var pending bool
	if err := s.store.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM settings WHERE key GLOB 'site_migration_pending:*' AND value GLOB 'switch:*')`).Scan(&pending); err != nil || !pending {
		return err
	}
	release, err := panelupdate.AcquireJob(dbPath)
	if err != nil {
		return errors.New("сверка смены транспорта заблокирована обслуживанием панели")
	}
	defer release()
	return s.transportSwitch().RecoverTransportSwitches(ctx)
}

func (s *Server) changeNodeTransport(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var req struct {
		ID        string `json:"id"`
		Transport string `json:"transport"`
		Port      int    `json:"port"`
		Shared    bool   `json:"shared_443"`
		Revision  string `json:"revision"`
		Confirm   bool   `json:"confirm"`
	}
	var keys map[string]any
	if err != nil || json.Unmarshal(raw, &keys) != nil {
		http.Error(w, "Неверный запрос", 400)
		return
	}
	api := s.nodesAPI()
	if id, _ := keys["id"].(string); id != "" {
		if err := api.CheckTransportChange(id); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
	}
	if json.Unmarshal(raw, &req, json.RejectUnknownMembers(true)) != nil || req.ID == "" || req.Transport == "" {
		http.Error(w, "Неверные параметры транспорта", 400)
		return
	}
	if len(keys) == 2 {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		s.nodesAPI().ChangeTransport(w, r)
		return
	}
	if !s.requireOwnerJSON(w, r) {
		return
	}
	tr := canonicalTransport(req.Transport)
	if _, ok := keys["shared_443"].(bool); !ok || !req.Confirm || !validSwitch(tr, req.Port) || len(req.Revision) != 64 || req.Shared && (req.Port != 443 || tr != tunnel.TCPReality && tr != tunnel.XHTTPReality) {
		http.Error(w, "Подтвердите проверенный транспорт и порт", 400)
		return
	}
	change := nodesapi.TransportPlan{ID: req.ID, Transport: tr, Port: req.Port, Shared443: req.Shared, Revision: req.Revision}
	s.confirmedMaintenance(w, req.ID, "transport", "Транспорт ноды "+req.ID, func() error { return s.applyNodeTransportPlan(change) })
}

func (s *Server) applyNodeTransportPlan(change nodesapi.TransportPlan) error {
	err := s.transportSwitch().ApplyTransportPlan(change, s.rewriteOutboundIf, func() error {
		cfg := panelupdate.RecoveryConfig{DB: restoreDBPath(), HealthURL: s.HealthURL(), Result: s.resultPath()}
		return panelupdate.CheckSiteBaseline(cfg, s.store.DB())
	})
	if err == nil {
		j := lookupApplyJob(change.ID)
		j.mu.Lock()
		j.transport, j.port = string(change.Transport), change.Port
		j.mu.Unlock()
	}
	return err
}

func validSwitch(tr tunnel.Transport, port int) bool {
	return tr != "awg" && tr.PortProtocol() != "" && port > 0 && port <= 65535
}

func (s *Server) nodeTransportPlan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOwnerSession(w, r) {
		return
	}
	q := r.URL.Query()
	id := q.Get("id")
	tr := canonicalTransport(q.Get("transport"))
	if len(q["id"]) != 1 || strings.TrimSpace(id) == "" || len(q["transport"]) != 1 || !validSwitch(tr, 1) {
		http.Error(w, "Неверная нода или транспорт", 400)
		return
	}
	node := s.getNode(id)
	if node == nil {
		http.Error(w, "Нода не найдена", 404)
		return
	}
	port := node.Port
	if q.Has("port") {
		var err error
		port, err = strconv.Atoi(q.Get("port"))
		if err != nil || len(q["port"]) != 1 || !validSwitch(tr, port) {
			http.Error(w, "port 1..65535", 400)
			return
		}
	}
	if p, e := s.preference(id); e != nil || p.Mode != "legacy" {
		http.Error(w, "Сначала верните исходный маршрут ноды", 409)
		return
	}
	plan := s.nodesAPI().PlanTransport(r.Context(), id, tr, port)
	if plan.Shared443 {
		cfg := panelupdate.RecoveryConfig{DB: restoreDBPath(), HealthURL: s.HealthURL(), Result: s.resultPath()}
		if panelupdate.CheckpointReady(s.store.DB(), "2.1.0") != nil || panelupdate.RecoveryReady(cfg) != nil {
			plan.Shared443 = false
			plan.Reason = "Общий TCP 443 требует подтверждённой MAIN и Recovery. Выберите отдельный порт."
		}
	}
	writeJSON(w, plan)
}

// applyTransport — синхронное ядро для прежних вызовов.
func (s *Server) applyTransport(nodeID string, tr tunnel.Transport) error {
	return s.nodesAPI().ApplyTransport(nodeID, tr)
}

// replaceMasterOutbound — единая точка сборки+записи outbound ноды на мастере.
func (s *Server) replaceMasterOutbound(nodeID string, tp tunnel.Params) error {
	return s.nodesAPI().ReplaceMasterOutbound(nodeID, tp)
}

// rebuildConfigClients — пересборка settings.clients всех user-inbound из БД.
func (s *Server) rebuildConfigClients(cfg map[string]any) {
	s.nodesAPI().RebuildConfigClients(cfg)
}
