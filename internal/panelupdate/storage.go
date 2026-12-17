package panelupdate

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
)

// StoragePaths is populated by the server, never from an HTTP request.
type StoragePaths struct {
	DB, Temp string
	Dev      bool
}
type StorageJob struct {
	Version     string `json:"version"`
	At          int64  `json:"at"`
	Status      string `json:"status"`
	Bytes       int64  `json:"bytes"`
	Reclaimable int64  `json:"reclaimable"`
	Archived    bool   `json:"archived"`
	Protected   bool   `json:"protected"`
	id          string
	plan        JobPlan
	result      UpdateResult
	stamp       int64
}
type StoragePlan struct {
	History     []StorageJob `json:"history"`
	Reclaimable int64        `json:"reclaimable"`
	Token       string       `json:"token"`
	Blocked     string       `json:"blocked"`
	files       []storageFile
	markers     map[string]string
}
type storageFile struct {
	path string
	info fs.FileInfo
	size int64
}

var (
	jobName         = regexp.MustCompile(`^panel-[0-9]{1,10}$`)
	earlierSnapshot = regexp.MustCompile(`^previous-state\.previous-[0-9]{16,20}$`)
	downloadDir     = regexp.MustCompile(`^xkit-panel-update-[0-9]{1,10}$`)
	errUnsafe       = errors.New("unverified update history")
)

func storageEntry(path string) (storageFile, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return storageFile{}, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Geteuid()) || (!info.IsDir() && (!info.Mode().IsRegular() || st.Nlink != 1)) {
		return storageFile{}, errUnsafe
	}
	return storageFile{path, info, st.Blocks * 512}, nil
}
func storageJSON(path string, v any) (storageFile, error) {
	f, err := storageEntry(path)
	if err != nil {
		return f, err
	}
	if f.info.IsDir() || f.info.Size() > 1<<20 {
		return f, errUnsafe
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(raw, v)
}

// Return only explicitly named members, children first. No recursive deletion.
func snapshotFiles(dir, db string, verify bool) (SnapshotManifest, []storageFile, error) {
	var m SnapshotManifest
	folder, err := storageEntry(dir)
	if err != nil || !folder.info.IsDir() {
		return m, nil, errUnsafe
	}
	manifest, err := storageJSON(filepath.Join(dir, "manifest.json"), &m)
	if err != nil || m.Recovery || m.Protocol != 1 || m.DB.Path != db || m.DB.Name != "panel.db.snapshot" || m.Binary.Name != "xkit-panel" || !m.Binary.Exists || !m.DB.Exists || !ValidTag(m.Build.Version, m.Build.Channel) {
		return m, nil, errUnsafe
	}
	config, err := storageEntry(filepath.Join(dir, "files"))
	if err != nil || !config.info.IsDir() {
		return m, nil, errUnsafe
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 {
		return m, nil, errUnsafe
	}
	list := []storageFile{}
	for i, member := range append([]SnapshotMember{m.Binary, m.DB}, m.Files...) {
		if i >= 2 && member.Name != fmt.Sprintf("files/%d", i-2) {
			return m, nil, errUnsafe
		}
		if !member.Exists {
			continue
		}
		f, e := storageEntry(filepath.Join(dir, member.Name))
		if e != nil || f.info.IsDir() {
			return m, nil, errUnsafe
		}
		list = append(list, f)
	}
	entries, err = os.ReadDir(config.path)
	if err != nil || len(entries) != len(list)-2 {
		return m, nil, errUnsafe
	}
	if verify {
		if _, err = VerifySnapshot(dir); err != nil {
			return m, nil, errUnsafe
		}
	}
	return m, append(list, config, manifest, folder), nil
}

func (p StoragePaths) readJob(base, id string) (StorageJob, error) {
	j := StorageJob{id: id, Status: "unknown", Protected: true}
	dir := filepath.Join(base, id)
	f, e := storageEntry(dir)
	if e != nil || !f.info.IsDir() {
		return j, errUnsafe
	}
	st, e := storageJSON(filepath.Join(dir, "status.json"), &j.result)
	// StartJob can leave an orphan before the worker publishes any status.
	// It is never a cleanup candidate or a verified rollback point.
	if os.IsNotExist(e) {
		j.At, j.stamp = f.info.ModTime().Unix(), f.info.ModTime().UnixNano()
		return j, nil
	}
	if e != nil || j.result.JobID != id {
		return j, errUnsafe
	}
	r := j.result
	j.At = st.info.ModTime().Unix()
	j.stamp = st.info.ModTime().UnixNano()
	switch r.Status {
	case "failed", "rolled_back", "installing", "preparing", "applied":
		j.Status = r.Status
	default:
		return j, errUnsafe
	}
	if ValidTag(r.TargetVersion, r.Channel) {
		j.Version = r.TargetVersion
	}
	if r.Status != "applied" {
		return j, nil
	}
	_, e = storageJSON(filepath.Join(dir, "plan.json"), &j.plan)
	plan := j.plan
	if e != nil || plan.ID != id || plan.StatusPath != st.path || plan.Channel != r.Channel || plan.Tag != j.Version || j.Version == "" || r.Restored || strings.TrimPrefix(r.Version, "v") != strings.TrimPrefix(plan.Tag, "v") || plan.Candidate != filepath.Join(dir, "candidate") || len(plan.SHA256) != 64 {
		return j, errUnsafe
	}
	return j, nil
}

func (p StoragePaths) Plan(ctx context.Context, keep, hours int, now time.Time) (StoragePlan, error) {
	return p.scan(ctx, keep, hours, now, false)
}
func (p StoragePaths) scan(ctx context.Context, keep, hours int, now time.Time, verify bool) (StoragePlan, error) {
	var out StoragePlan
	if keep < 2 || keep > 10 || hours < 24 || hours > 720 || !filepath.IsAbs(p.DB) {
		return out, errUnsafe
	}
	base := filepath.Dir(p.DB)
	jobs := filepath.Join(base, "update-jobs")
	if real, e := filepath.EvalSymlinks(base); e != nil || real != base {
		return out, errUnsafe
	}
	root, e := storageEntry(jobs)
	if os.IsNotExist(e) {
		return out, nil
	}
	if e != nil || !root.info.IsDir() {
		return out, errUnsafe
	}
	entries, e := os.ReadDir(jobs)
	if e != nil || len(entries) > 4096 {
		return out, errUnsafe
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if !jobName.MatchString(entry.Name()) {
			continue
		}
		j, e := p.readJob(jobs, entry.Name())
		if e != nil || j.Status == "installing" || j.Status == "preparing" {
			out.Blocked = "Есть незавершённое или непроверенное обновление"
		}
		out.History = append(out.History, j)
	}
	sort.SliceStable(out.History, func(i, j int) bool { return out.History[i].stamp > out.History[j].stamp })
	if out.Blocked != "" {
		return out, nil
	}
	stable := filepath.Join(base, "stable-baseline")
	if _, err := os.Lstat(stable); p.Dev || !os.IsNotExist(err) {
		m, _, err := snapshotFiles(stable, p.DB, verify)
		if err != nil || m.Build.Channel != "main" {
			out.Blocked = "Не подтверждена стабильная точка восстановления"
			return out, nil
		}
	}
	h := sha256.New()
	out.markers = make(map[string]string)
	fmt.Fprintln(h, keep, hours)
	retained := 0
	for i := range out.History {
		j := &out.History[i]
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		fmt.Fprintln(h, j.id, j.stamp, j.Status, j.Version, j.plan.SHA256)
		if j.Status != "applied" {
			continue
		}
		dir := filepath.Join(jobs, j.id)
		files, err := os.ReadDir(dir)
		if err != nil {
			return StoragePlan{}, err
		}
		old := !time.Unix(0, j.stamp).After(now.Add(-time.Duration(hours) * time.Hour))
		markerPath := filepath.Join(dir, "archived.json")
		var marker string
		_, markerErr := storageJSON(markerPath, &marker)
		if !os.IsNotExist(markerErr) && (markerErr != nil || marker != j.plan.SHA256) {
			return StoragePlan{}, errUnsafe
		}
		_, err = os.Lstat(filepath.Join(dir, "previous-state"))
		if os.IsNotExist(err) {
			if markerErr != nil {
				return StoragePlan{}, errUnsafe
			}
			j.Archived = true
		} else if err != nil {
			return StoragePlan{}, err
		} else {
			retained++
		}
		prune := old && retained > keep && !j.Archived
		if prune && os.IsNotExist(markerErr) {
			out.markers[markerPath] = j.plan.SHA256
		}
		add := func(f storageFile, remove bool) {
			j.Bytes += f.size
			if remove {
				out.files = append(out.files, f)
				j.Reclaimable += f.size
				fmt.Fprintln(h, f.path, f.info.ModTime().UnixNano(), f.info.Sys().(*syscall.Stat_t).Ino, f.size)
			}
		}
		// Old jobs have no provenance for /tmp. A matching filename alone is not proof.
		for _, f := range p.download(j.plan, verify) {
			add(f, true)
		}
		// Finish duplicates before the primary; missing primary then means complete.
		sort.SliceStable(files, func(i, k int) bool { return files[i].Name() != "previous-state" && files[k].Name() == "previous-state" })
		for _, entry := range files {
			name := entry.Name()
			path := filepath.Join(dir, name)
			switch {
			case name == "plan.json" || name == "status.json" || name == "archived.json":
				continue
			case name == "candidate":
				f, e := storageEntry(path)
				if e != nil || f.info.IsDir() {
					return StoragePlan{}, errUnsafe
				}
				if verify {
					if sum, e := FileDigest(path); e != nil || sum != j.plan.SHA256 {
						return StoragePlan{}, errUnsafe
					}
				}
				add(f, true)
			case name == "previous-state" || earlierSnapshot.MatchString(name):
				remove := prune || old && name != "previous-state" && !j.Archived
				list, e := out.snapshotTargets(path, p.DB, j.result.PreviousVersion, verify, remove)
				if e != nil {
					return StoragePlan{}, errUnsafe
				}
				for _, f := range list {
					add(f, remove)
				}
			}
		}

		j.Protected = !prune && !j.Archived
		out.Reclaimable += j.Reclaimable
	}
	if out.Reclaimable > 0 {
		out.Token = fmt.Sprintf("%x", h.Sum(nil))
	}
	return out, nil
}

// Persist the verified manifest hash outside the snapshot before unlinking any
// member. A retry may skip missing files, never new or changed files. The
// manifest itself is removed last, immediately before the empty directory.
func (s *StoragePlan) snapshotTargets(dir, db, version string, verify, remove bool) ([]storageFile, error) {
	marker := dir + ".cleanup.json"
	var saved string
	_, err := storageJSON(marker, &saved)
	if os.IsNotExist(err) || !remove {
		m, list, e := snapshotFiles(dir, db, verify)
		if e != nil || m.Build.Version != version {
			return nil, errUnsafe
		}
		if remove {
			hash, e := FileDigest(filepath.Join(dir, "manifest.json"))
			if e != nil {
				return nil, e
			}
			s.markers[marker] = hash

		}
		return list, nil
	}
	if err != nil || len(saved) != 64 {
		return nil, errUnsafe
	}
	folder, e := storageEntry(dir)
	if e != nil || !folder.info.IsDir() {
		return nil, errUnsafe
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	if len(entries) == 0 {
		return []storageFile{folder}, nil
	}
	var m SnapshotManifest
	manifest, e := storageJSON(filepath.Join(dir, "manifest.json"), &m)
	if e != nil || m.DB.Path != db || m.Build.Version != version || m.Binary.Name != "xkit-panel" || m.DB.Name != "panel.db.snapshot" {
		return nil, errUnsafe
	}
	if sum, e := FileDigest(manifest.path); e != nil || sum != saved {
		return nil, errUnsafe
	}
	config, e := storageEntry(filepath.Join(dir, "files"))
	hasConfig := e == nil
	if (hasConfig && !config.info.IsDir()) || (!hasConfig && !os.IsNotExist(e)) {
		return nil, errUnsafe
	}
	count := len(entries) - 1
	if hasConfig {
		children, e := os.ReadDir(config.path)
		if e != nil {
			return nil, e
		}
		count += len(children) - 1
	}
	var list []storageFile
	for i, item := range append([]SnapshotMember{m.Binary, m.DB}, m.Files...) {
		if i >= 2 && item.Name != fmt.Sprintf("files/%d", i-2) {
			return nil, errUnsafe
		}
		if !item.Exists {
			continue
		}
		f, e := storageEntry(filepath.Join(dir, item.Name))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || f.info.IsDir() {
			return nil, errUnsafe
		}
		if verify {
			if sum, e := FileDigest(f.path); e != nil || sum != item.SHA256 {
				return nil, errUnsafe
			}
		}
		list = append(list, f)
	}
	if len(list) != count {
		return nil, errUnsafe
	}
	if hasConfig {
		list = append(list, config)
	}
	return append(list, manifest, folder), nil
}

func (p StoragePaths) download(plan JobPlan, verify bool) []storageFile {
	path := plan.Download
	dir := filepath.Dir(path)
	name := filepath.Base(path)
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(dir) != p.Temp || !downloadDir.MatchString(filepath.Base(dir)) || (name != "xkit-panel-linux-64" && name != "xkit-panel-linux-arm64-v8a") {
		return nil
	}
	folder, e := storageEntry(dir)
	if e != nil || !folder.info.IsDir() || folder.info.Mode().Perm()&0077 != 0 {
		return nil
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 1 {
		return nil
	}
	f, e := storageEntry(path)
	if e != nil || f.info.IsDir() {
		return nil
	}
	if verify {
		if sum, e := FileDigest(path); e != nil || sum != plan.SHA256 {
			return nil
		}
	}
	return []storageFile{f, folder}
}

// Clean re-plans under the shared update/restore gate. A changed preview never authorizes a different deletion.
func (p StoragePaths) Clean(ctx context.Context, keep, hours int, now time.Time, token string) (int64, error) {
	return p.CleanWithProgress(ctx, keep, hours, now, token, nil)
}

// Progress is reported only after the locked verification pass and after
// successful unlinks. Observer callbacks never decide what may be removed.
func (p StoragePaths) CleanWithProgress(ctx context.Context, keep, hours int, now time.Time, token string, progress func(int64)) (int64, error) {
	if token == "" {
		return 0, errUnsafe
	}
	release, e := AcquireJob(p.DB)
	if e != nil {
		return 0, e
	}
	defer release()
	plan, e := p.scan(ctx, keep, hours, now, true)
	if e != nil || plan.Blocked != "" || token != plan.Token {
		return 0, errUnsafe
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	for name, value := range plan.markers {
		data, err := json.Marshal(value)
		if err != nil {
			return 0, err
		}
		if err = util.WriteFileAtomic(name, data, 0600); err != nil {
			return 0, err
		}
	}
	var freed int64
	if progress != nil {
		progress(0)
	}
	for _, target := range plan.files {
		root, e := os.OpenRoot(filepath.Dir(target.path))
		if e != nil {
			return freed, e
		}
		name := filepath.Base(target.path)
		current, e := root.Lstat(name)
		if e != nil || !os.SameFile(current, target.info) {
			root.Close()
			return freed, errUnsafe
		}
		e = root.Remove(name)
		root.Close()
		if e != nil {
			return freed, e
		}
		freed += target.size
		if progress != nil {
			progress(freed)
		}
	}
	return freed, nil
}
