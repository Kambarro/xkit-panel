package doctorapi

import (
	"context"
	_ "embed"
	"errors"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

//go:embed renewal.py
var renewalWorker string

var renewalName = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// InspectRenewal reads configuration only. No ACME, challenge or nginx test.
func InspectRenewal(ctx context.Context, domain string) Check {
	c := Check{ID: "cert_renewal", Name: "Автопродление TLS", Status: "unknown"}
	if net.ParseIP(domain) != nil {
		c.Detail = "Для IP-адреса проверка доменного сертификата не применяется"
		return c
	}
	c.Status, c.Detail = runRenewal(ctx, "inspect", domain, 6*time.Second)
	return c
}

// ConfigureRenewal requires the caller's nginx/restore lock, a stock XKIT
// vhost and explicit consent (or a newly issued installer-owned lineage).
func ConfigureRenewal(ctx context.Context, domain string) error {
	status, detail := runRenewal(ctx, "configure", domain, 4*time.Minute)
	if status != "ok" {
		return errors.New(detail)
	}
	return nil
}

var renewalStamp = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RenewalOffer never starts Certbot. An empty result means manual review only.
func RenewalOffer(ctx context.Context, domain string) string {
	status, stamp := runRenewal(ctx, "offer", domain, 6*time.Second)
	if status != "ok" || !renewalStamp.MatchString(stamp) {
		return ""
	}
	return stamp
}

// ApplyRenewalOffer also checks the snapshot in the worker before any writes.
func ApplyRenewalOffer(ctx context.Context, domain, stamp string) error {
	if !renewalStamp.MatchString(stamp) {
		return errors.New("Повторите проверку автопродления")
	}
	status, detail := runRenewal(ctx, "configure:"+stamp, domain, 4*time.Minute)
	if status != "ok" {
		return errors.New(detail)
	}
	return nil
}

func runRenewal(ctx context.Context, action, domain string, timeout time.Duration) (string, string) {
	if len(domain) > 246 || !renewalName.MatchString(domain) {
		return "unknown", "Не указан канонический домен Certbot"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-IB", "-c", renewalWorker, action, domain)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8"}
	cmd.Dir = "/"
	// Configure must reap the separate Certbot session before the caller can
	// release its lock. A WaitDelay would SIGKILL only the Python supervisor.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	if action == "inspect" {
		cmd.WaitDelay = 12 * time.Second
	}
	out, err := cmd.Output()
	status, detail, found := strings.Cut(strings.TrimSpace(string(out)), ":")
	if found && detail != "" && !strings.ContainsAny(detail, "\r\n") {
		if status == "error" || (err == nil && (status == "ok" || status == "unknown" || status == "warn")) {
			return status, detail
		}
	}
	return "unknown", "Не удалось подтвердить автопродление: проверьте Python 3 и настройки Certbot вручную"
}
