package api

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
)

// A fresh, one-use offer belongs to the exact check, not the current screen.
func (s *Server) doctorRepair(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID      string `json:"id"`
		Confirm bool   `json:"confirm"`
		Key     string `json:"key"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || json.Unmarshal(raw, &body, json.RejectUnknownMembers(true)) != nil || body.ID == "" || !body.Confirm {
		http.Error(w, "Подтвердите конкретное исправление", 400)
		return
	}
	site := strings.HasPrefix(body.ID, "node-camo:")
	if site && body.Key == "" {
		// Old panels must refresh before applying anything; preserve site preflight feedback.
		if !s.canPublishNodeSite(r) {
			w.WriteHeader(403)
			writeJSON(w, map[string]any{"ok": false, "error": "Требуется сессия администратора"})
			return
		}
		_, detail := s.nodesAPI().CheckNodeCamo(r.Context(), strings.TrimPrefix(body.ID, "node-camo:"))
		w.WriteHeader(409)
		writeJSON(w, map[string]any{"ok": false, "error": "Повторите проверку: " + detail})
		return
	}
	if !s.requireOwnerJSON(w, r) {
		return
	}
	snap, c := s.doctorOffer(body.ID, body.Key)
	if c.ID == "" || s.doctorBusy.Load() {
		http.Error(w, "Проверка устарела или ещё идёт. Повторите диагностику", 409)
		return
	}
	if body.ID == "ufw" || site {
		if !s.doctorBusy.CompareAndSwap(false, true) {
			http.Error(w, "Проверка уже идёт", 409)
			return
		}
		defer s.doctorBusy.Store(false)
		release, err := panelUpdateAcquireLock()
		if err != nil {
			http.Error(w, "Обслуживание панели уже идёт", 409)
			return
		}
		defer release()
		if !s.doctorLast.CompareAndSwap(snap, nil) {
			http.Error(w, "Повторите проверку", 409)
			return
		}
		if site {
			n := s.getNode(c.NodeID)
			if n == nil || !n.Enabled || n.Host != c.NodeHost || n.SSHPort != c.NodePort || c.Code != "camo" {
				http.Error(w, "Нода изменилась", 409)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			s.doctorFix(w, r)
			return
		}
		s.firewallSync(w, r)
		return
	}
	target := "@doctor"
	if c.NodeID != "" {
		target += "/" + c.NodeID
	}
	// Clone before returning 202. Only public, fixed error messages go to history.
	request := r.Clone(context.WithoutCancel(r.Context()))
	s.confirmedMaintenance(w, target, "doctor", "Доктор: "+target+" · "+c.ID+" · "+c.Name, func() error {
		return s.runDoctorRepair(request.Context(), snap, c, func(ctx context.Context) error {
			if masterOfferID(c.ID) {
				return s.repairMasterCheck(ctx, c)
			}
			if c.ID == "f2b" {
				state := securityapi.MasterFail2ban(ctx, s.store)
				if state.ServiceActive || state.RepairBlock != "" {
					return errors.New("Проверьте состояние Fail2ban ещё раз")
				}
			}
			if err := s.doctorAPI().Restore(request.WithContext(ctx), c.ID); err != nil {
				return errors.New("Восстановление не подтверждено. Повторите диагностику")
			}
			if c.ID == "f2b" && !securityapi.MasterFail2ban(ctx, s.store).Protected {
				return errors.New("Защита SSH не подтверждена")
			}
			return ctx.Err()
		})
	})
}

// The agent owns the UDP tunnel. A healthy agent after restart does not prove
// traffic was restored, so refuse replacement for both live and saved cascades.
func (s *Server) agentRepairSafe(id string) bool {
	cascadesMu.Lock()
	live := cascades[id] != nil
	cascadesMu.Unlock()
	n := s.pathNode(id)
	return !live && n != nil && n.Enabled && n.Tunnel != "awg"
}

func (s *Server) restoreDoctorXray(ctx context.Context) error {
	if s.xray == nil || s.ctrl == nil {
		return errors.New("Управление Xray недоступно")
	}
	if exec.CommandContext(ctx, "/usr/local/bin/xray", "run", "-test", "-config", masterConfigPath).Run() != nil {
		return errors.New("Проверьте конфигурацию Xray")
	}
	return s.runXrayAndSync(ctx, "start")
}

func (s *Server) doctorRealityReady(parent context.Context) bool {
	if s.xray == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	ib, err := s.store.GetInbound(realityAnchorTag)
	if err != nil || ib == nil || !ib.Enabled || ib.Protocol != "vless" || ib.Security != "reality" {
		return false
	}
	users := map[string]map[string]string{ib.Tag: {}}
	return s.fleetReadAccess(ctx, users) && s.xray.HasInboundAccounts(ctx, ib.Tag, ib.Protocol, inboundRestoreFlow(*ib), users[ib.Tag])
}

func (s *Server) doctorOffer(id, key string) (*doctorSnapshot, DoctorCheck) {
	snap := s.doctorLast.Load()
	var c DoctorCheck
	if id == "ssh_primary" || id == "ssh_fallback" || id == "f2b_bans" || retiredCoverID(id) {
		return snap, c // Diagnostic only, including a stale confirmation.
	}
	if snap != nil && time.Since(time.Unix(snap.TS, 0)) >= 0 && time.Since(time.Unix(snap.TS, 0)) < time.Hour && key != "" {
		for _, row := range snap.Checks {
			if row.Key == key && row.ID == id && row.Fixable && !row.Repairable {
				if masterOfferID(id) && (!s.validMasterOffer(row) || time.Since(time.Unix(snap.TS, 0)) >= 5*time.Minute) {
					break
				}
				c = row
				break
			}
		}
	}
	return snap, c
}

func (s *Server) runDoctorRepair(parent context.Context, snap *doctorSnapshot, c DoctorCheck, master func(context.Context) error) error {
	if !s.doctorBusy.CompareAndSwap(false, true) {
		return errors.New("Проверка уже идёт")
	}
	defer s.doctorBusy.Store(false)
	if !s.doctorLast.CompareAndSwap(snap, nil) {
		return errors.New("Повторите проверку")
	}
	limit := 4 * time.Minute
	if c.ID == "cert_renewal" && c.NodeID == "" {
		limit = 7 * time.Minute
	}
	ctx, stop := context.WithTimeout(parent, limit)
	defer stop()
	if c.NodeID != "" {
		// Do not mask the transport receipt or suspend failover during SSH maintenance.
		release := s.reserveSurvey(c.NodeID)
		if release == nil {
			return errors.New("Нода занята")
		}
		defer release()
		unlock, err := s.nodesAPI().LockNodeChange(c.NodeID)
		if err != nil {
			return errors.New("Нода занята. Завершите изменения и повторите проверку")
		}
		defer unlock()
		n := s.getNode(c.NodeID)
		if n == nil || !n.Enabled || n.Health == "provisioning" || n.Host != c.NodeHost || n.SSHPort != c.NodePort || surveyRunning(c.NodeID) {
			return errors.New("Нода изменилась или занята")
		}
		if c.Code == "agent" {
			gate := &s.pathSlot(n.ID).agentMu
			if !gate.TryLock() {
				return errors.New("идёт настройка AWG")
			}
			defer gate.Unlock()
			if !s.agentRepairSafe(n.ID) {
				return errors.New("переустановка агента может прервать AWG")
			}
		}
		return s.doctorAPI().RestoreNode(ctx, *n, c.Code)
	}
	if master == nil {
		return errors.New("исправление доступно только в панели")
	}
	return master(ctx)
}
