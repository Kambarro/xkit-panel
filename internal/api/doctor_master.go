package api

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
)

func masterOfferID(id string) bool {
	switch id {
	case "cert_renewal", "nginx_response", "xray_response", "nginx_config":
		return true
	}
	return doctorCoverPort(id) != 0
}

func (s *Server) validMasterOffer(c DoctorCheck) bool {
	if c.NodeID != "" || c.Stamp == "" || !c.Fixable || c.Repairable || (c.Status != "warn" && c.Status != "error") {
		return false
	}
	if c.ID == "cert_renewal" {
		return c.Domain != "" && c.Domain == s.domain
	}
	return c.Domain == "" && masterOfferID(c.ID)
}

// Dashboard and Doctor need the domain even after repair to verify the receipt.
// The separate anonymized report and the CLI do not receive this field.
func (s *Server) offerRenewal(ctx context.Context, c *DoctorCheck) {
	if c.ID != "cert_renewal" {
		return
	}
	if c.Status == "ok" {
		c.Domain = s.domain
		return
	}
	if c.Status != "warn" {
		return
	}
	vhost := renewalVhostStamp(nginxConfPath, s.apiPrefix, s.domain)
	if vhost == "" {
		return
	}
	if stamp := doctorapi.RenewalOffer(ctx, s.domain); stamp != "" {
		c.Stamp, c.Domain, c.Fixable, c.FixLabel = vhost+":"+stamp, s.domain, true, "Настроить автопродление"
	}
}

// startMaintenance already owns the same Recovery lock as nginxlock.Acquire.
func (s *Server) repairMasterCheck(ctx context.Context, c DoctorCheck) error {
	if !s.validMasterOffer(c) {
		return errors.New("Повторите диагностику мастера")
	}
	if port := doctorCoverPort(c.ID); port != 0 {
		return s.repairCover(ctx, port, c.Stamp)
	}
	switch c.ID {
	case "nginx_config", "nginx_response", "xray_response":
		return s.repairWebHealth(ctx, c.ID, c.Stamp)
	case "cert_renewal":
		vhost, stamp, ok := strings.Cut(c.Stamp, ":")
		if !ok || vhost == "" || renewalVhostStamp(nginxConfPath, s.apiPrefix, c.Domain) != vhost {
			return errors.New("Конфигурация nginx изменилась. Повторите проверку")
		}
		if exec.CommandContext(ctx, "/usr/sbin/nginx", "-t").Run() != nil {
			return errors.New("Проверьте конфигурацию nginx перед настройкой продления")
		}
		if err := doctorapi.ApplyRenewalOffer(ctx, c.Domain, stamp); err != nil {
			return err
		}
		if InspectMasterRenewal(ctx, s.apiPrefix, c.Domain).Status != "ok" || renewalVhostStamp(nginxConfPath, s.apiPrefix, c.Domain) != vhost {
			return errors.New("Не удалось подтвердить автопродление после настройки")
		}
		return ctx.Err()
	}
	return errors.New("Исправление недоступно")
}

func (s *Server) runDoctorChecks() []DoctorCheck {
	// Run independent local probes alongside the slower node checks. No
	// goroutine outlives this snapshot, including on timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	web := make(chan []DoctorCheck, 1)
	go func() {
		rows, stamps := s.doctorWebHealth(ctx)
		for i := range rows {
			rows[i].Stamp = stamps[rows[i].ID]
		}
		web <- rows
	}()
	port := make(chan []DoctorCheck, 1)
	go func() { port <- s.doctorCoverChecks(ctx) }()
	checks := s.doctorAPI().Checks()
	// Do not consume the local confirmation budget waiting for remote nodes.
	offerCtx, stop := context.WithTimeout(context.Background(), 19*time.Second)
	defer stop()
	for i := range checks {
		s.offerRenewal(offerCtx, &checks[i])
	}
	return append(append(checks, <-web...), <-port...)
}
