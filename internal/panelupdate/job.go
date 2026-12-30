package panelupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
)

type JobPlan struct {
	ID          string  `json:"id"`
	RouteTarget string  `json:"route_target,omitempty"` // final tag approved before a mandatory restart
	Tag         string  `json:"tag"`
	Channel     string  `json:"channel"`
	Candidate   string  `json:"candidate"`
	Download    string  `json:"download,omitempty"` // original verified panel download, not the staged copy
	SHA256      string  `json:"sha256"`
	StatusPath  string  `json:"status_path"`
	Timeout     int     `json:"timeout"`
	NotBefore   float64 `json:"not_before"`
}

// LaunchWorker is the only service-launch seam. Production launches a transient
// SERVICE with its own cgroup; exec acknowledgement alone is not job readiness.
var LaunchWorker = func(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
	if e != nil {
		return fmt.Errorf("independent update launcher: %w: %s", e, out)
	}
	return nil
}

// StartDevBridge is local-only. Preserve the existing main baseline and
// use the same lock, database checks, restart and rollback as an HTTP job.
func StartDevBridge(c RecoveryConfig, candidate, verifiedSHA string) (string, error) {
	c = c.Defaults()
	b := CurrentBuild()
	if b.Channel != "dev" || b.Dirty || b.Version != "2.0.2-dev.5" {
		return "", fmt.Errorf("unsupported bridge target")
	}
	if err := c.Validate(); err != nil {
		return "", err
	}
	if err := RecoveryReady(c); err != nil {
		return "", err
	}
	old, err := InspectBuild(c.Bin)
	if err != nil {
		return "", err
	}
	if old.Channel != "dev" || old.Dirty || (old.Version != "2.0.2-dev.3" && old.Version != "2.0.2-dev.4") {
		return "", fmt.Errorf("bridge requires installed dev.3 or dev.4")
	}
	if err = CheckPanelHealth(c.HealthURL, old.Version, 3*time.Second); err != nil {
		return "", err
	}
	base, err := VerifySnapshot(filepath.Join(filepath.Dir(c.DB), "stable-baseline"))
	if err != nil {
		return "", err
	}
	if base.Build.Channel != "main" {
		return "", fmt.Errorf("invalid stable baseline")
	}
	return StartJob(c, JobPlan{Candidate: candidate, Tag: b.Version, Channel: "dev", SHA256: verifiedSHA, Timeout: 90})
}

func StartJob(c RecoveryConfig, p JobPlan) (string, error) {
	c = c.Defaults()
	if e := c.Validate(); e != nil {
		return "", e
	}
	worker, cleanup, e := guardedWorker(c, CurrentBuild().Channel == "dev")
	if e != nil {
		return "", e
	}
	defer cleanup()
	if !ValidTag(p.Tag, p.Channel) {
		return "", fmt.Errorf("invalid selected release/channel")
	}
	sum, e := FileDigest(p.Candidate)
	if e != nil {
		return "", e
	}
	if sum != p.SHA256 {
		return "", fmt.Errorf("verified candidate changed")
	}
	info, e := InspectBuild(p.Candidate)
	if e != nil {
		return "", e
	}
	if strings.TrimPrefix(info.Version, "v") != strings.TrimPrefix(p.Tag, "v") || info.Channel != p.Channel {
		return "", fmt.Errorf("build identity differs from selected release")
	}
	// Prepare private job input under the same gate, without publishing global
	// status. The independent worker reacquires it before its first announcement.
	release, e := AcquireJob(c.DB)
	if e != nil {
		return "", e
	}
	jobs := filepath.Join(filepath.Dir(c.DB), "update-jobs")
	if e = os.MkdirAll(jobs, 0700); e != nil {
		release()
		return "", e
	}
	d, e := os.MkdirTemp(jobs, "panel-")
	if e != nil {
		release()
		return "", e
	}
	p.ID = filepath.Base(d)
	p.StatusPath = filepath.Join(d, "status.json")
	p.NotBefore = float64(time.Now().Add(time.Second).UnixMilli()) / 1000
	target := filepath.Join(d, "candidate")
	if e = util.CopyFileAtomic(p.Candidate, target, 0700); e != nil {
		release()
		return "", e
	}
	p.Candidate = target
	b, e := json.Marshal(p)
	if e == nil {
		e = util.WriteFileAtomic(filepath.Join(d, "plan.json"), b, 0600)
	}
	release()
	if e != nil {
		return "", e
	}
	args := []string{"--quiet", "--collect", "--property=Type=exec", "--unit=xkit-panel-update-" + p.ID, "python3"}
	args = append(args, worker...)
	if e = LaunchWorker(append(args, "apply", filepath.Join(d, "plan.json"))...); e != nil {
		return "", e
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		raw, e := os.ReadFile(p.StatusPath)
		if e == nil {
			var status struct {
				Status string `json:"status"`
				Error  string `json:"error"`
			}
			if e = json.Unmarshal(raw, &status); e != nil {
				return "", e
			}
			if status.Status == "failed" || status.Status == "rolled_back" {
				return "", fmt.Errorf("update job rejected: %s", status.Error)
			}
			return p.ID, nil
		}
		if !os.IsNotExist(e) {
			return "", e
		}
		time.Sleep(20 * time.Millisecond)
	}
	return "", fmt.Errorf("independent worker did not acknowledge durable lock/readiness; no successful install is claimed")
}
