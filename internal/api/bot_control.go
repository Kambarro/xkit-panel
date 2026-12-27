package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kambarro/xkit-panel/internal/bot"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func (s *Server) ProvisionBotClientAccess(ctx context.Context, email string) error {
	a := s.clientsAPI()
	cl, err := s.store.GetClient(email)
	if err != nil || cl == nil || !cl.Enabled {
		return errors.New("подписка недоступна")
	}
	// An AWG-only user may not have a peer until provisioning. Without
	// either path, fail before any runtime changes so enable can roll back.
	if cfg, e := s.store.GetAWGServer(); e != nil || cfg == nil || !cfg.Enabled {
		if !a.HasProfileLinks(cl.UUID, cl.Email, cl.Name, cl.SubID) {
			return errors.New("нет доступного профиля")
		}
	}
	confirmed, err := a.ProvisionWithReceipt(ctx, email)
	if err != nil {
		return err
	}
	if !confirmed {
		return bot.ErrAccessUnconfirmed
	}
	return nil
}

func (s *Server) botControl() *bot.Control {
	return &bot.Control{
		Health: s.botHealth,
		HasLinks: func(uuid, email, name, subID string) bool {
			return s.clientsAPI().HasProfileLinks(uuid, email, name, subID)
		},
		History: func(n store.Node) (nodesapi.SSHState, int) {
			if s.ctrl == nil {
				return s.sshHistory.For(n), 0
			}
			return s.sshHistory.For(n), s.ctrl.ProbeStatus(n).Recovery
		},
		Toggle: s.botToggle,
		Check:  s.nodesAPI().CheckAccess,
		Compare: func(ctx context.Context, n store.Node) nodesapi.SurveyReport {
			return s.nodesAPI().Compare(ctx, n, s.reserveSurvey)
		},
		Plan: s.botPlan, Apply: s.botApply,
		Doctor: s.botDoctor, Fix: s.botFix,
	}
}

// Only cached observations here: opening the main menu must not run a probe.
func (s *Server) botHealth() (int64, string) {
	var verified int64
	if s.backupMgr != nil {
		verified = s.backupMgr.LastVerified()
	}
	snap := s.doctorLast.Load()
	if snap == nil || len(snap.Checks) == 0 {
		return verified, "нет отчёта"
	}
	issues := 0
	for _, c := range snap.Checks {
		if c.Status != "ok" && c.Status != "info" {
			issues++
		}
	}
	return verified, fmt.Sprintf("замечаний: %d · %s", issues, time.Unix(snap.TS, 0).UTC().Format("02.01 15:04 UTC"))
}

func (s *Server) botToggle(ctx context.Context, n store.Node) bool {
	if s.ctrl == nil || ctx.Err() != nil {
		return false
	}
	// Sync can notify the bot while it is stopping. Once admitted, the panel
	// owns the change and its receipt, not the polling goroutine.
	target := "@toggle/" + n.ID
	job, _ := s.startMaintenance(target, "node_toggle", "Telegram: состояние ноды "+n.ID, func() error {
		done := s.reserveSurvey(n.ID)
		if done == nil {
			return errors.New("нода занята")
		}
		defer done()
		work, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		if _, awg := s.cascadeMTUs()[n.ID]; awg || s.pathChangeBlock(n.ID, false) != "" || !s.nodesAPI().ToggleConfirmed(work, n) {
			return errors.New("проверьте настройки ноды, резерв и маршрутизацию")
		}
		return nil
	})
	return waitControlJob(ctx, target, job, "node_toggle", nodesapi.TransportPlan{})
}

func (s *Server) botTransportCurrent(ctx context.Context, n store.Node) bool {
	if _, awg := s.cascadeMTUs()[n.ID]; awg {
		return false
	}
	current := s.getNode(n.ID)
	return current != nil && current.Name == n.Name && current.Tunnel == n.Tunnel && current.Port == n.Port && current.TunnelCfg == n.TunnelCfg && n.Enabled && s.store.NodeTrafficAllowed(ctx, n.ID, n.Host, n.SSHPort)
}

func (s *Server) botPlan(ctx context.Context, n store.Node, selection string) nodesapi.TransportPlan {
	tr := tunnel.Transport(selection)
	if !validSwitch(tr, n.Port) || canonicalTransport(n.Tunnel) == tr || s.pathChangeBlock(n.ID, false) != "" || !s.botTransportCurrent(ctx, n) {
		return nodesapi.TransportPlan{}
	}
	api := s.nodesAPI()
	p := api.PlanTransport(ctx, n.ID, tr, n.Port)
	// A suggestion is not a checked plan. Sharing HTTPS remains web-only.
	if p.Conflict && validSwitch(tr, p.SuggestedPort) && ctx.Err() == nil {
		p = api.PlanTransport(ctx, n.ID, tr, p.SuggestedPort)
	}
	if !s.botTransportCurrent(ctx, n) {
		return nodesapi.TransportPlan{}
	}
	return p
}

func (s *Server) botApply(ctx context.Context, n store.Node, p nodesapi.TransportPlan) bool {
	if !p.Applicable || p.Conflict || p.Shared443 || !validSwitch(p.Transport, p.Port) || p.ID != n.ID || p.OriginalPort != n.Port || len(p.Revision) != 64 || canonicalTransport(n.Tunnel) == p.Transport {
		return false
	}
	if !s.pathGuard.TryLock() {
		return false
	}
	if s.pathChangeBlock(n.ID, false) != "" || !s.botTransportCurrent(ctx, n) || s.nodesAPI().CheckTransportChange(n.ID) != nil || ctx.Err() != nil {
		s.pathGuard.Unlock()
		return false
	}
	job, _ := s.startMaintenance(n.ID, "transport", "Telegram: транспорт ноды "+n.ID, func() error { return s.applyNodeTransportPlan(p) })
	s.pathGuard.Unlock()
	return waitControlJob(ctx, n.ID, job, "transport", p)
}

// A lost receipt, idle registry or changed port is not a successful switch.
func waitControlJob(ctx context.Context, id, job, kind string, p nodesapi.TransportPlan) bool {
	if job == "" || job == id {
		return false
	}
	for ctx.Err() == nil {
		r := migrationJobStatus(id, job)
		if r["id"] != id || r["job_id"] != job || r["kind"] != kind {
			return false
		}
		if r["status"] != "pending" {
			return r["status"] == "applied" && r["done"] == true && (kind == "doctor" || kind == "node_toggle" || kind == "transport" && p.ID == id && r["port"] == p.Port && r["transport"] == string(p.Transport))
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(500 * time.Millisecond):
		}
	}
	return false
}

func (s *Server) botDoctor(ctx context.Context, refresh bool) (int64, []DoctorCheck) {
	snap := s.doctorLast.Load()
	if refresh && ctx.Err() == nil {
		snap = s.checkOnce(func() []DoctorCheck {
			d := s.doctorAPI()
			d.SSHNode = func(n store.Node, script string) (string, error) {
				probe, stop := context.WithTimeout(ctx, 15*time.Second)
				defer stop()
				return d.NodeCommand(probe, n, script)
			}
			d.NodePaths = func(id, host string) (string, string) {
				return s.nodesAPI().CurrentPaths(ctx, id, host).DoctorSummary()
			}
			checks := d.Checks()
			if ctx.Err() != nil {
				return nil
			}
			return checks
		})
	}
	if snap == nil || ctx.Err() != nil {
		return 0, nil
	}
	return snap.TS, snap.Checks
}

// Only the node's stopped Xray. RestoreNode rechecks the agent before and
// after start and validates the config. No generic fix endpoint for the bot.
func (s *Server) botFix(ctx context.Context, want DoctorCheck) bool {
	snap, c := s.doctorOffer(want.ID, want.Key)
	if c.NodeID == "" || c.NodeID != want.NodeID || c.NodeHost != want.NodeHost || c.NodePort != want.NodePort || c.Code != "xray" || c.Status != "error" || s.doctorBusy.Load() || ctx.Err() != nil {
		return false
	}
	target := "@doctor/" + c.NodeID
	job, _ := s.startMaintenance(target, "doctor", "Telegram: Xray ноды "+c.NodeID, func() error {
		return s.runDoctorRepair(context.Background(), snap, c, nil)
	})
	return waitControlJob(ctx, target, job, "doctor", nodesapi.TransportPlan{})
}
