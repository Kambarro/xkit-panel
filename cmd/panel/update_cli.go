package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/kambarro/xkit-panel/internal/api"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

// runUpdateCLI executes before flags/store/services are initialized. A broken
// primary panel is never needed by the separately installed recovery tool.
func runUpdateCLI(args []string) bool {
	var err error
	switch args[0] {
	case "--build-info":
		err = json.NewEncoder(os.Stdout).Encode(panelupdate.CurrentBuild())
	case "--recovery-file":
		if len(args) != 2 {
			err = fmt.Errorf("recovery file operation required")
		} else {
			err = panelupdate.RunFileHelper(args[1], os.Stdin, os.Stdout)
		}
	case "--check-db":
		if len(args) != 2 {
			err = fmt.Errorf("DB path required")
		} else {
			err = panelupdate.CheckDatabase(args[1])
		}
	case "--snapshot-db":
		if len(args) != 3 {
			err = fmt.Errorf("source and destination DB paths required")
		} else {
			err = store.SnapshotFile(args[1], args[2])
		}
	case "--install-recovery":
		fs := flag.NewFlagSet("--install-recovery", flag.ContinueOnError)
		db := fs.String("db", env("XKIT_DB", "/var/lib/xkit-panel/panel.db"), "effective SQLite path")
		health := fs.String("health-url", panelupdate.PanelHealthURL, "effective loopback health URL")
		root := fs.String("root", panelupdate.RecoveryRoot, "recovery installation directory")
		bin := fs.String("bin", panelupdate.PanelBinPath, "primary panel executable")
		service := fs.String("service", panelupdate.PanelServiceName, "panel systemd service")
		if err = fs.Parse(args[1:]); err == nil {
			var self string
			self, err = os.Executable()
			if err == nil {
				err = panelupdate.InstallRecovery(panelupdate.RecoveryConfig{Root: *root, Bin: *bin, DB: *db, HealthURL: *health, Service: *service}, self, api.ReleaseTrustAnchor())
			}
			if err == nil {
				fmt.Println("Independent recovery installed; main panel executable is not required for SSH recovery")
			}
		}
	default:
		return false
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "XKIT update/recovery:", err)
		os.Exit(1)
	}
	return true
}
