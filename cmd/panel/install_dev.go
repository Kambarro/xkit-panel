package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/kambarro/xkit-panel/internal/api"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// The installer starts MAIN once. Only its independent worker can create a
// stable baseline after stopping the panel and roll back a failed first DEV.
func finishDevInstall(config panelupdate.RecoveryConfig, self, stable, target string) error {
	c := config.Defaults()
	if !panelupdate.ValidTag(stable, "main") || !panelupdate.ValidTag(target, "dev") {
		return fmt.Errorf("invalid MAIN/DEV pair")
	}
	steps, err := panelupdate.UpdateSteps(stable, target)
	if err != nil || len(steps) != 1 || steps[0] != target {
		return fmt.Errorf("direct DEV transition unavailable")
	}
	data := filepath.Dir(c.DB)
	for _, path := range []string{filepath.Join(data, "stable-baseline"), filepath.Join(data, "update-jobs"), c.Result} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return fmt.Errorf("not a fresh installation; use panel updates")
		}
	}
	arch, err := panelupdate.AssetArch()
	if err != nil {
		return err
	}
	devDir := filepath.Dir(self)
	verify := func(bin, dir, version, channel string) (panelupdate.BuildInfo, string, error) {
		var empty panelupdate.BuildInfo
		digest, e := panelupdate.FileDigest(bin)
		if e != nil {
			return empty, "", e
		}
		if e = api.VerifyLocalRelease("xkit-panel-"+arch, bin, filepath.Join(dir, "SHA256SUMS"), filepath.Join(dir, "SHA256SUMS.sig")); e != nil {
			return empty, "", e
		}
		build, e := panelupdate.InspectBuild(bin)
		if e != nil || build.Version != version || build.Channel != channel || build.Dirty || build.Commit == "" {
			return empty, "", fmt.Errorf("unverified %s build", channel)
		}
		return build, digest, nil
	}
	mainBuild, mainSum, err := verify(c.Bin, filepath.Dir(devDir), stable, "main")
	if err != nil {
		return err
	}
	devBuild, devSum, err := verify(self, devDir, target, "dev")
	if err != nil {
		return err
	}
	tool, err := panelupdate.FileDigest(filepath.Join(c.Root, "xkit-panel-tool"))
	if err != nil || tool != mainSum {
		return fmt.Errorf("Recovery is not from the selected MAIN")
	}
	deadline := time.Now().Add(45 * time.Second)
	for panelupdate.CheckPanelHealth(c.HealthURL, stable, 3*time.Second) != nil {
		if time.Now().After(deadline) {
			return fmt.Errorf("MAIN not ready")
		}
		time.Sleep(time.Second)
	}
	id, err := panelupdate.StartJob(c, panelupdate.JobPlan{Candidate: self, Tag: target, Channel: "dev", SHA256: devSum, Timeout: 90})
	if err != nil {
		return err
	}
	// The global receipt is published before the final private job status.
	path := filepath.Join(data, "update-jobs", id, "status.json")
	deadline = time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		r, e := panelupdate.ReadUpdateResult(path)
		if e != nil || r.JobID != id || r.TargetVersion != target || r.Channel != "dev" {
			return fmt.Errorf("unconfirmed DEV job %s", id)
		}
		switch r.Status {
		case "preparing", "installing":
			time.Sleep(500 * time.Millisecond)
			continue
		case "applied":
			if r.Restored || r.Version != target || r.Commit != devBuild.Commit || r.PreviousVersion != stable {
				return fmt.Errorf("wrong DEV receipt %s", id)
			}
		default:
			return fmt.Errorf("DEV job %s: %s", id, r.Status)
		}
		sum, e := panelupdate.FileDigest(c.Bin)
		if e != nil || sum != devSum {
			return fmt.Errorf("installed DEV digest mismatch")
		}
		m, e := panelupdate.VerifySnapshot(filepath.Join(data, "stable-baseline"))
		if e != nil || m.Build != mainBuild || m.Binary.SHA256 != mainSum {
			return fmt.Errorf("MAIN baseline not verified")
		}
		return panelupdate.CheckPanelHealth(c.HealthURL, target, 5*time.Second)
	}
	return fmt.Errorf("DEV job %s timed out; inspect status before retrying", id)
}
