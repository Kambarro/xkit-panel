package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/api"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// Only the installer or an administrator with an explicit, matching domain
// may change Certbot. Do not initialize a store, routes or background services.
func tlsRenewalCLI(args []string) error {
	if os.Geteuid() != 0 || len(args) == 0 {
		return errors.New("проверку TLS запускайте от root на мастере")
	}
	repair := args[0] == "--repair-tls-renewal"
	if (repair && (len(args) != 3 || args[1] != "--confirm")) || (!repair && (len(args) != 1 || args[0] != "--check-tls-renewal")) {
		return errors.New("проверка: --check-tls-renewal; изменение: --repair-tls-renewal --confirm ДОМЕН")
	}
	// An SSH disconnect must not release the job lock while Certbot is writing.
	parent, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGTERM, os.Interrupt)
	defer stop()
	if repair {
		// Use the canonical installer DB lock, never an inherited XKIT_DB override.
		release, err := panelupdate.AcquireJob((panelupdate.RecoveryConfig{}).Defaults().DB)
		if err != nil {
			return errors.New("не удалось получить блокировку обслуживания мастера")
		}
		defer release()
	}
	domain, secret := readServiceEnv()
	if domain == "" || secret == "" || (repair && args[2] != domain) {
		return errors.New("домен не совпадает с установленной панелью или настройки не подтверждены")
	}
	ctx, cancel := context.WithTimeout(parent, 7*time.Minute)
	defer cancel()
	if repair {
		if err := api.ConfigureMasterRenewal(ctx, "/"+secret, domain); err != nil {
			return err
		}
	}
	check := api.InspectMasterRenewal(ctx, "/"+secret, domain)
	if check.Status != "ok" {
		return errors.New(check.Detail)
	}
	if repair {
		fmt.Println("Проверка staging пройдена. Подтверждены webroot, deploy hook nginx и таймер. Рабочий сертификат не заменялся.")
	} else {
		fmt.Println(check.Detail)
	}
	return nil
}
