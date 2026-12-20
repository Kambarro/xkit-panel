package panelupdate

import (
	"errors"
	"path/filepath"
)

// VerifyContinuation joins the global result and the worker's private receipt.
// A browser tab, an old healthy panel or a pending job cannot authorize a hop.
func VerifyContinuation(db, result, id, target string, build BuildInfo) error {
	invalid := errors.New("не подтверждены предыдущий этап обновления и выбранная версия")
	if !jobName.MatchString(id) || build.Channel != "main" || !IsCheckpoint(build.Version) || build.Commit == "" || build.Dirty || build.Protocol != 1 {
		return invalid
	}
	from, e := parseRelease(build.Version)
	if e != nil {
		return invalid
	}
	to, e := parseRelease(target)
	if e != nil || from.compare(to) >= 0 {
		return invalid
	}
	current, e := ReadUpdateResult(result)
	if e != nil || current.JobID != id || current.Status != "applied" || current.Restored || current.Error != "" || current.Version != build.Version || current.TargetVersion != build.Version || current.Channel != build.Channel || current.Commit != build.Commit {
		return invalid
	}
	jobs := filepath.Join(filepath.Dir(db), "update-jobs")
	j, e := (StoragePaths{DB: db}).readJob(jobs, id)
	if e != nil || j.Status != "applied" || j.result.Error != "" || j.result.Commit != build.Commit || j.Version != build.Version || j.plan.RouteTarget != target {
		return invalid
	}
	// Check the running inode, not a path that may already have been replaced.
	sum, e := FileDigest("/proc/self/exe")
	if e != nil || sum != j.plan.SHA256 {
		return invalid
	}
	return nil
}
