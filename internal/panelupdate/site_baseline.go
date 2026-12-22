package panelupdate

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

const siteMinimum = "2.1.0"

var errSiteBaseline = errors.New("нужна проверенная точка возврата на MAIN 2.1.0 или новее")

// Called only for a confirmed migration, under the shared update/restore lock.
// A direct MAIN update saves previous-state, not the offline stable-baseline.
func CheckSiteBaseline(c RecoveryConfig, db *sql.DB) error {
	c = c.Defaults()
	if err := CheckpointReady(db, siteMinimum); err != nil {
		return err
	}
	if c.Validate() != nil || RecoveryReady(c) != nil {
		return errors.New("не подтверждена готовность независимого Recovery")
	}
	dir := filepath.Join(filepath.Dir(c.DB), "stable-baseline")
	before, err := os.Lstat(dir)
	if err == nil {
		older, err := checkSiteSnapshot(c, dir)
		if err != nil || !older {
			return err
		}
	} else if !os.IsNotExist(err) {
		return errSiteBaseline
	}

	// Never seed from DEV, an unverified replacement on disk or a damaged backup.
	build := CurrentBuild()
	installed, err := storageEntry(c.Bin)
	if err != nil || installed.info.Mode().Perm()&0022 != 0 || build.Channel != "main" || build.Dirty || build.Commit == "" || build.Protocol != 1 {
		return errSiteBaseline
	}
	self, err := os.Stat("/proc/self/exe")
	if err != nil || !os.SameFile(self, installed.info) {
		return errSiteBaseline
	}
	digest, err := FileDigest("/proc/self/exe")
	if err != nil {
		return errSiteBaseline
	}
	spec := SnapshotSpec{BinPath: c.Bin, DBPath: c.DB, Dir: dir, Build: build, ConfigFiles: c.Files}
	err = createSnapshot(spec, func(stage string, m SnapshotManifest) error {
		if m.Binary.SHA256 != digest {
			return errSiteBaseline
		}
		if older, err := checkSiteSnapshot(c, stage); err != nil || older {
			return errSiteBaseline
		}
		// Refuse drift while the new image was being verified.
		now, e := os.Lstat(dir)
		if before == nil {
			if !os.IsNotExist(e) {
				return errSiteBaseline
			}
		} else {
			if e != nil || !os.SameFile(before, now) {
				return errSiteBaseline
			}
			if older, e := checkSiteSnapshot(c, dir); e != nil || !older {
				return errSiteBaseline
			}
		}
		return nil
	})
	if err != nil {
		return errors.New("не удалось подготовить проверенную точку возврата на MAIN до подключения сайта")
	}
	if older, err := checkSiteSnapshot(c, dir); err != nil || older {
		return errSiteBaseline
	}
	return nil
}

// Only a complete, verified but obsolete MAIN may be archived and replaced.
func checkSiteSnapshot(c RecoveryConfig, dir string) (older bool, err error) {
	m, files, err := snapshotFiles(dir, c.DB, true)
	if err != nil || m.Binary.Path != c.Bin || m.Build.Channel != "main" || m.Build.Dirty || m.Build.Commit == "" || m.Build.Protocol != 1 {
		return false, errSiteBaseline
	}
	for _, f := range files {
		if f.info.Mode().Perm()&0022 != 0 {
			return false, errSiteBaseline
		}
	}
	floor, _ := parseRelease(siteMinimum)
	version, err := parseRelease(m.Build.Version)
	if err != nil {
		return false, errSiteBaseline
	}
	bin := filepath.Join(dir, m.Binary.Name)
	if actual, e := InspectBuild(bin); e != nil || actual != m.Build {
		return false, errSiteBaseline
	}
	if version.compare(floor) < 0 {
		return true, nil
	}
	if checkExistingDB(filepath.Join(dir, m.DB.Name), siteMinimum) != nil {
		return false, errSiteBaseline
	}
	base := filepath.Dir(c.DB)
	// Like the recovery worker, test the saved executable on a private SQLite copy.
	tmp, err := os.MkdirTemp(base, ".site-check-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "panel.db")
	if err := store.SnapshotFile(c.DB, path); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, bin, "--check-db", path).Run() != nil {
		return false, errors.New("возврат на сохранённую MAIN с текущими данными не подтверждён")
	}
	return false, nil
}
