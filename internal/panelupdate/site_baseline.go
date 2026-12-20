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

// CheckSiteBaseline is called under the update lock. A DB checkpoint alone
// does not prove offline recovery can preserve a shared site and current data.
func CheckSiteBaseline(c RecoveryConfig, db *sql.DB) error {
	const minimum = "2.1.0"
	c = c.Defaults()
	if err := CheckpointReady(db, minimum); err != nil {
		return err
	}
	if c.Validate() != nil || RecoveryReady(c) != nil {
		return errors.New("не подтверждена готовность независимого Recovery")
	}
	base := filepath.Dir(c.DB)
	dir := filepath.Join(base, "stable-baseline")
	invalid := errors.New("нужна проверенная точка возврата на MAIN 2.1.0 или новее")
	m, files, err := snapshotFiles(dir, c.DB, true)
	if err != nil || m.Binary.Path != c.Bin || m.Build.Channel != "main" || m.Build.Dirty || m.Build.Commit == "" || m.Build.Protocol != 1 {
		return invalid
	}
	for _, f := range files {
		if f.info.Mode().Perm()&0022 != 0 {
			return invalid
		}
	}
	floor, _ := parseRelease(minimum)
	version, err := parseRelease(m.Build.Version)
	if err != nil || version.compare(floor) < 0 || checkExistingDB(filepath.Join(dir, m.DB.Name), minimum) != nil {
		return invalid
	}
	bin := filepath.Join(dir, m.Binary.Name)
	if actual, e := InspectBuild(bin); e != nil || actual != m.Build {
		return invalid
	}
	// Like the recovery worker, test the saved executable on a private SQLite copy.
	tmp, err := os.MkdirTemp(base, ".site-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "panel.db")
	if err := store.SnapshotFile(c.DB, path); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, bin, "--check-db", path).Run() != nil {
		return errors.New("возврат на сохранённую MAIN с текущими данными не подтверждён")
	}
	return nil
}
