package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

const tlsJournal = "/var/lib/xkit-tls/pending.json"

// Read-only. The target always comes from a recognized local template, never the API.
func masterTLSPlan(ctx context.Context, prefix, domain string) (doctorapi.RenewalSite, error) {
	var plan doctorapi.RenewalSite
	if net.ParseIP(domain) != nil || domain == "" {
		return plan, errors.New("Для IP-адреса настройка доменного сертификата не применяется")
	}
	conf, _, err := panelNginxFile(nginxConfPath)
	if err != nil {
		return plan, errors.New("Не подтверждены путь, владелец или права штатного сайта nginx")
	}
	state, mode, e := panelNginxFile(nginxConfPath + ".api-state")
	if os.IsNotExist(e) {
		if _, e = os.Lstat(nginxConfPath + ".pre-api.bak"); !os.IsNotExist(e) {
			return plan, errors.New("Незавершённое обновление шаблона nginx")
		}
	} else if e != nil || mode != 0600 || state != "applied\n" {
		return plan, errors.New("Не подтверждено завершение обновления шаблона nginx")
	}
	next, err := renewalTemplate(conf, prefix, domain)
	if err != nil {
		return plan, err
	}
	if coverFilesPresent() {
		layout := coverFiles(ctx, domain, conf)
		if layout == nil || len(layout.owners) == 0 {
			return plan, errors.New("Не подтверждена принадлежность дополнительного сайта HTTPS")
		}
		part := "# configuration file " + nginxConfPath + ":\n" + conf + "\n"
		plan.Companions = fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Replace(layout.dump(), part, "", 1))))
	}
	plan.Old, plan.New = conf, next
	return plan, nil
}

func InspectMasterRenewal(ctx context.Context, prefix, domain string) DoctorCheck {
	c, _ := checkMasterRenewal(ctx, prefix, domain, doctorapi.InspectRenewal(ctx, domain))
	return c
}

// For a pending migration only its worker can supply the locked Certbot inspection.
func checkMasterRenewal(ctx context.Context, prefix, domain string, c DoctorCheck) (DoctorCheck, doctorapi.RenewalSite) {
	if net.ParseIP(domain) != nil {
		return c, doctorapi.RenewalSite{}
	}
	p, err := masterTLSPlan(ctx, prefix, domain)
	if err != nil || p.Old != p.New {
		if c.Status == "ok" {
			c.Status = "warn"
		}
		if err != nil {
			c.Detail = err.Error() + ". " + c.Detail
		} else {
			c.Detail = "Требуется обновить штатный шаблон nginx для TLS. " + c.Detail
		}
	}
	return c, p
}

// The installer uses a freshly issued webroot before Xray or the panel can start.
// A legacy site is never admitted through this exception.
func ConfigureMasterRenewal(ctx context.Context, prefix, domain string) error {
	_, err := os.Lstat((panelupdate.RecoveryConfig{}).Defaults().DB)
	return applyMasterTLS(ctx, prefix, domain, "", os.IsNotExist(err))
}

// Caller already holds the common maintenance lock until readback or rollback.
func applyMasterTLS(ctx context.Context, prefix, domain, expected string, bootstrap bool) error {
	site, err := masterTLSPlan(ctx, prefix, domain)
	if err != nil {
		return err
	}
	site.Bootstrap = bootstrap
	var check DoctorCheck
	if err = site.Plan(ctx, domain, &check); err != nil {
		return err
	}
	if expected != "" && expected != check.Stamp {
		return errWebChanged
	}
	site.Stamp = check.Stamp
	return site.Apply(ctx, domain, func(ctx context.Context, inspected DoctorCheck) error {
		final, after := checkMasterRenewal(ctx, prefix, domain, inspected)
		if final.Status != "ok" {
			return errors.New("Не удалось подтвердить автопродление после настройки")
		}
		if after.Old != site.New || after.Companions != site.Companions {
			return errWebChanged
		}
		return ctx.Err()
	})
}

// A restart can only compensate a previously authorized transaction, not start one.
func (s *Server) recoverTLS() error {
	if _, err := os.Lstat(tlsJournal); os.IsNotExist(err) {
		return nil
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	if err := doctorapi.RecoverRenewal(ctx, s.domain); err != nil {
		s.store.AddEvent("doctor", "error", "Доктор: требуется проверка прерванной настройки TLS", "{}")
		return errors.New("откат TLS не подтверждён; проверьте Доктор")
	}
	s.store.AddEvent("doctor", "warn", "Доктор: прерванная настройка TLS отменена, настройки восстановлены", "{}")
	return nil
}
