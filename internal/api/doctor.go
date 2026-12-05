package api

// doctor.go — HTTP-слой самодиагностики. Логика (17 проверок мастера и нод,
// исправления, отчёт для комьюнити с обезличиванием) — в internal/doctorapi
// (этап 1.4, шаг 2.6). Здесь только сборка домена из остальных доменов.
//
// GET  /api/doctor — прогон проверок
// POST /api/doctor/fix {id} — исправление
// GET  /api/doctor/report — обезличенный отчёт (JSON для issue)

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/doctorapi"
)

// DoctorCheck — тип проверки; алиас, чтобы код нод/диагностики не переписывать.
type DoctorCheck = doctorapi.Check

// doctorAPI собирает домен диагностики: все внешние действия — из своих
// доменов (firewall, reality, hysteria2, бэкапы, SSH нод, BBR).
func (s *Server) doctorAPI() *doctorapi.API {
	return doctorapi.New(doctorapi.Deps{
		Store:        s.store,
		Version:      s.version,
		Domain:       func() string { return s.domain },
		AgentPort:    agentPort,
		NeededPorts:  s.neededPorts,
		SyncFirewall: s.syncFirewall,
		FixReality:   s.fixReality,
		FixHysteria2: s.fixHysteria2,
		Hy2Smoke:     s.doctorHy2Smoke,
		BackupMgr:    func() *backup.Manager { return s.backupMgr },
		AgentToken:   s.agentToken,
		SSH:          s.sshToNode,
		Congestion:   currentCongestionControl,
		ApplyBBR:     applyBBR,
	})
}

func (s *Server) doctorRun(w http.ResponseWriter, r *http.Request) {
	s.doctorAPI().Run(w, r)
}

func (s *Server) runDoctorChecks() []DoctorCheck { return s.doctorAPI().Checks() }

func (s *Server) doctorFix(w http.ResponseWriter, r *http.Request) {
	s.doctorAPI().Fix(w, r)
}

func (s *Server) doctorReport(w http.ResponseWriter, r *http.Request) {
	s.doctorAPI().Report(w, r)
}
