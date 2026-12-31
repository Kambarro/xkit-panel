package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/dnssystem"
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
func (s *Server) offerRenewal(ctx context.Context, c *DoctorCheck) (plan doctorapi.RenewalSite) {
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
	plan, err := masterTLSPlan(ctx, s.apiPrefix, s.domain)
	if err == nil {
		err = plan.Plan(ctx, s.domain, c)
	}
	if err != nil {
		if err.Error() != c.Detail && !strings.HasPrefix(c.Detail, err.Error()+". ") {
			c.Detail = err.Error() + ". " + c.Detail
		}
		return
	}
	if !c.TLSTemplate && !c.TLSMethod && !c.TLSHook && !c.TLSWebroot && !c.TLSTimer {
		c.Stamp = ""
		return
	}
	c.Domain, c.Fixable, c.FixLabel = s.domain, true, "Настроить автопродление"
	if c.TLSTemplate || c.TLSMethod {
		c.Detail = "Обнаружена устаревшая схема автопродления TLS. Рекомендуется переход на актуальную схему XKIT. " + c.Detail
	}
	return plan
}

// The probes run independently. TLS can add ACME on top of the web repair.
func (w *webSite) matchesRenewal(plan doctorapi.RenewalSite) bool {
	if w == nil || w.conf != plan.Old || plan.Old == plan.New {
		return false
	}
	companions := ""
	if w.covers != nil {
		companions = fmt.Sprintf("%x", w.other)
	}
	return companions == plan.Companions && (w.next == plan.New || w.next == strings.Replace(plan.New, renewalACME, "", 1))
}

func mergeRenewalTemplate(c *DoctorCheck, plan doctorapi.RenewalSite, w *webSite, rows []DoctorCheck) {
	var cfg *DoctorCheck
	var responding bool
	for i := range rows {
		switch rows[i].ID {
		case "nginx_config":
			cfg = &rows[i]
		case "nginx_response":
			responding = rows[i].Status == "ok"
		}
	}
	if responding && cfg != nil && w.matchesRenewal(plan) {
		// A previous bind repair can leave a different .doctor.bak. If only
		// ACME is missing, there is no partial repair or backup to validate.
		current := w.next == w.conf && cfg.Status == "ok"
		partial := w.next != w.conf && cfg.Status == "warn" && cfg.Fixable && cfg.Stamp != ""
		if current || partial {
			cfg.Fixable, cfg.Stamp, cfg.FixLabel = false, "", ""
			cfg.Status, cfg.Detail = "info", "Шаблон nginx будет обновлён при настройке автопродления TLS"
			return
		}
	}
	c.Fixable, c.Stamp, c.FixLabel, c.Domain = false, "", "", ""
	c.TLSTemplate, c.TLSMethod, c.TLSHook, c.TLSWebroot, c.TLSTimer = false, false, false, false, false
	c.RepairHint = &doctorapi.RepairHint{
		Code: "tls_nginx",
		RU:   "Состояние nginx неоднозначно. Чтобы не нарушить доступ, Доктор не изменит шаблон. Проверьте конфигурацию и ответ nginx, затем повторите диагностику.",
		EN:   "The nginx state is ambiguous. To avoid interrupting access, Doctor will not change the template. Check the nginx configuration and response, then run Doctor again.",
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
		return applyMasterTLS(ctx, s.apiPrefix, c.Domain, c.Stamp, false)
	}
	return errors.New("Исправление недоступно")
}

func (s *Server) runDoctorChecks() []DoctorCheck {
	// Run independent local probes alongside the slower node checks. No
	// goroutine outlives this snapshot, including on timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	type webResult struct {
		rows []DoctorCheck
		site *webSite
	}
	web := make(chan webResult, 1)
	go func() {
		rows, stamps, site := s.inspectWebHealth(ctx)
		for i := range rows {
			rows[i].Stamp = stamps[rows[i].ID]
		}
		web <- webResult{rows, site}
	}()
	port := make(chan []DoctorCheck, 1)
	go func() { port <- s.doctorCoverChecks(ctx) }()
	dnsStatus := make(chan dnssystem.Response, 1)
	go func() { dnsStatus <- dnssystem.SavedStatus(ctx) }()
	checks := s.doctorAPI().Checks()
	if status := <-dnsStatus; status.Changed || status.State == "conflict" || status.State == "error" {
		detail := "Сохранённые настройки DNS не удалось проверить. Откройте Настройки → DNS серверов."
		if status.Changed || status.Reason == "external_change" {
			detail = "Системный DNS изменён вне панели. Проверьте порядок в Настройки → DNS серверов. Автоматического восстановления нет."
		}
		checks = append(checks, DoctorCheck{ID: "dns_system", Name: "Системный DNS", Status: "warn", Detail: detail})
	}
	// Do not consume the local confirmation budget waiting for remote nodes.
	offerCtx, stop := context.WithTimeout(context.Background(), 19*time.Second)
	defer stop()
	var renewal *DoctorCheck
	var plan doctorapi.RenewalSite
	for i := range checks {
		if checks[i].ID == "cert_renewal" {
			renewal = &checks[i]
			plan = s.offerRenewal(offerCtx, renewal)
		}
	}
	result := <-web
	if renewal != nil && renewal.TLSTemplate && s.validMasterOffer(*renewal) {
		mergeRenewalTemplate(renewal, plan, result.site, result.rows)
	}
	return append(append(checks, result.rows...), <-port...)
}
