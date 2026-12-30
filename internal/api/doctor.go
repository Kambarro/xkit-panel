package api

// doctor.go — HTTP-слой самодиагностики. Логика (17 проверок мастера и нод,
// исправления, отчёт для комьюнити с обезличиванием) — в internal/doctorapi
// (этап 1.4, шаг 2.6). Здесь только сборка домена из остальных доменов.
//
// GET  /api/doctor — прогон проверок
// POST /api/doctor/fix {id} — исправление
// GET  /api/doctor/report — обезличенный отчёт (JSON для issue)

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/doctorapi"
	"github.com/kambarro/xkit-panel/internal/securityapi"
)

// DoctorCheck — тип проверки; алиас, чтобы код нод/диагностики не переписывать.
type DoctorCheck = doctorapi.Check

// doctorAPI собирает домен диагностики: все внешние действия — из своих
// доменов (firewall, reality, hysteria2, бэкапы, SSH нод, BBR).
func (s *Server) doctorAPI() *doctorapi.API {
	nodes := s.nodesAPI()
	return doctorapi.New(doctorapi.Deps{
		CheckRenewal: func(ctx context.Context, domain string) DoctorCheck {
			return InspectMasterRenewal(ctx, s.apiPrefix, domain)
		},
		MasterSecurity:    s.doctorSSHChecks,
		CheckMasterCamo:   nodes.CheckMasterCamo,
		CheckNodeSecurity: s.securityAPI().CheckNodeSecurity,
		CheckNodeCamo:     nodes.CheckNodeCamo,
		RepairNodeCamo:    nodes.RepairNodeCamo,
		CanRepairNodeCamo: s.canPublishNodeSite,
		Store:             s.store,
		Version:           s.version,
		Domain:            func() string { return s.domain },
		AgentPort:         agentPort,
		UFWChecks:         s.firewallAPI().Checks,
		SyncFirewall:      s.firewallSync,
		FixFail2ban:       s.fixFail2ban,
		FixReality:        s.fixReality,
		FixHysteria2:      s.fixHysteria2,
		Hy2Smoke:          s.doctorHy2Smoke,
		BackupMgr:         func() *backup.Manager { return s.backupMgr },
		AgentToken:        s.agentToken,
		SSHNode:           nodes.DoctorSSH,
		InstallAgent:      nodes.RepairAgent,
		NodeCommand:       nodes.DoctorCommand,
		NodePaths: func(id, host string) (string, string) {
			return s.nodesAPI().CurrentPaths(context.Background(), id, host).DoctorSummary()
		},
		Congestion:   currentCongestionControl,
		RestoreXray:  s.restoreDoctorXray,
		RealityReady: s.doctorRealityReady,
	})
}

func (s *Server) fixFail2ban(r *http.Request) error {
	if s.auth == nil || r.Context().Value(apiKeyCtxKey{}) != nil {
		return os.ErrPermission
	}
	if user := s.auth.User(r); user == "" || user != s.auth.AdminUsername() {
		return os.ErrPermission
	}
	return securityapi.SetupMasterFail2ban(securityapi.MasterSSHPort(s.store), true)
}

func (s *Server) doctorRun(w http.ResponseWriter, r *http.Request) {
	report := s.checkOnce(s.runDoctorChecks)
	if report == nil {
		http.Error(w, "Проверка уже идёт", http.StatusConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Doctor-Time", strconv.FormatInt(report.TS, 10))
	writeJSON(w, s.doctorForRequest(r, report).Checks)
}

type doctorSnapshot struct {
	TS     int64         `json:"ts"`
	Checks []DoctorCheck `json:"checks"`
}

// Ручной и фоновый запуски не должны одновременно опрашивать ноды.
func (s *Server) checkOnce(run func() []DoctorCheck) *doctorSnapshot {
	if !s.doctorBusy.CompareAndSwap(false, true) {
		return nil
	}
	defer s.doctorBusy.Store(false)
	checks := run()
	if checks == nil {
		return nil
	}
	for i := range checks {
		c := &checks[i]
		if c.ID == "ssh_fallback" || c.ID == "ssh_primary" {
			c.Key = "" // Only the owner preview can issue an SSH confirmation.
			continue
		}
		if c.Code == "agent" && c.Fixable && !s.agentRepairSafe(c.NodeID) {
			c.Fixable, c.FixLabel, c.Key = false, "", ""
			c.Detail += ". Переустановка может прервать AWG. Проверьте каскад в настройках ноды."
		}
		// Fail2ban can unban an address between the jail read and an nft write.
		if c.ID == "f2b_bans" || retiredCoverID(c.ID) || (masterOfferID(c.ID) && !s.validMasterOffer(*c)) {
			c.Fixable, c.Repairable, c.Key, c.FixLabel = false, false, "", ""
		}
		if checks[i].Fixable && !checks[i].Repairable && (checks[i].Status == "warn" || checks[i].Status == "error") {
			checks[i].Key = newUUID()
		}
	}
	r := &doctorSnapshot{TS: time.Now().Unix(), Checks: checks}
	s.doctorLast.Store(r)
	return r
}

func (s *Server) StartDoctor(parent context.Context) context.CancelFunc {
	return s.scheduleDoctor(parent, time.Minute, time.Hour, s.runDoctorChecks)
}

func (s *Server) scheduleDoctor(parent context.Context, first, interval time.Duration, run func() []DoctorCheck) context.CancelFunc {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		timer := time.NewTimer(first)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if ctx.Err() != nil {
					return
				}
				s.checkOnce(run)
				timer.Reset(interval)
			}
		}
	}()
	return cancel
}

func (s *Server) doctorFix(w http.ResponseWriter, r *http.Request) {
	s.doctorAPI().Fix(w, r)
}

func (s *Server) doctorReport(w http.ResponseWriter, r *http.Request) {
	if !s.doctorBusy.CompareAndSwap(false, true) {
		http.Error(w, "Проверка уже идёт", http.StatusConflict)
		return
	}
	defer s.doctorBusy.Store(false)
	s.doctorAPI().Report(w, r)
}
