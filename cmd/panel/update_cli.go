package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kambarro/xkit-panel/internal/api"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

// runUpdateCLI executes before flags/store/services are initialized. A broken
// primary panel is never needed by the separately installed recovery tool.
func runUpdateCLI(args []string) bool {
	var err error
	switch args[0] {
	case "--finish-dev-install":
		if len(args) != 3 || os.Geteuid() != 0 {
			err = fmt.Errorf("fresh DEV installation requires root and both release versions")
			break
		}
		var self string
		if self, err = os.Executable(); err == nil {
			err = finishDevInstall(panelupdate.RecoveryConfig{}, self, args[1], args[2])
		}
	case "--bridge-dev":
		if len(args) != 1 {
			err = fmt.Errorf("--bridge-dev takes no arguments")
			break
		}
		var id string
		id, err = bridgeDev()
		if err == nil {
			fmt.Println("Update started, not yet confirmed:", id)
		}
	case "--build-info":
		err = json.NewEncoder(os.Stdout).Encode(struct {
			panelupdate.BuildInfo
			DNSState bool `json:"dns_state_v1"`
		}{panelupdate.CurrentBuild(), true})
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
			err = panelupdate.CheckDatabaseForVersion(args[1], Version)
		}
	case "--snapshot-db":
		if len(args) != 3 {
			err = fmt.Errorf("source and destination DB paths required")
		} else {
			err = store.SnapshotFile(args[1], args[2])
		}
	case "--recover-offline":
		if len(args) != 1 || os.Geteuid() != 0 {
			err = fmt.Errorf("--recover-offline requires root and takes no arguments")
			break
		}
		err = panelupdate.RecoverOffline(panelupdate.RecoveryRoot)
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

// One-time local entry point for dev.3/.4: their HTTP handler cannot start
// a job with the signed 1.9.x recovery. Verify externally BEFORE invocation.
func bridgeDev() (string, error) {
	b := panelupdate.CurrentBuild()
	if b.Channel != "dev" || b.Dirty || b.Version != "2.0.2-dev.5" || b.Commit == "" {
		return "", fmt.Errorf("clean dev release required")
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	arch, err := panelupdate.AssetArch()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(self)
	sum, err := panelupdate.FileDigest(self)
	if err != nil {
		return "", err
	}
	if err = api.VerifyLocalRelease("xkit-panel-"+arch, self, filepath.Join(dir, "SHA256SUMS"), filepath.Join(dir, "SHA256SUMS.sig")); err != nil {
		return "", err
	}
	return panelupdate.StartDevBridge(panelupdate.RecoveryConfig{}, self, sum)
}
