package api

import (
	"context"
	"errors"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
)

// A valid certificate alone does not establish that nginx serves its webroot.
func InspectMasterRenewal(ctx context.Context, prefix, domain string) DoctorCheck {
	c := doctorapi.InspectRenewal(ctx, domain)
	if !masterRenewalVhost(nginxConfPath, prefix, domain) {
		if c.Status == "ok" {
			c.Status = "warn"
		}
		c.Detail = "Штатный сайт XKIT с проверкой ACME не подтверждён. " + c.Detail
	}
	return c
}

// The caller holds the master maintenance lock until the final readback.
func ConfigureMasterRenewal(ctx context.Context, prefix, domain string) error {
	if !masterRenewalVhost(nginxConfPath, prefix, domain) {
		return errors.New("штатный сайт XKIT с проверкой ACME не подтверждён")
	}
	return doctorapi.ConfigureRenewal(ctx, domain)
}
