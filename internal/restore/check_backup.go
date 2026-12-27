package restore

import (
	"github.com/kambarro/xkit-panel/internal/xrayupdate"
	"os"
	"path/filepath"
)

// Check the actual archive, not just the input files. Conversion is confined
// to the disposable staging directory. Never call Apply during verification.
func CheckBackup(path, dbPath, binary string) error {
	dir, err := os.MkdirTemp("", "xkit-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	lay := LayoutOf(dbPath, filepath.Dir(dbPath))
	if err = PreflightExtract(path, dir, lay); err != nil {
		return err
	}
	if err = ValidateStaging(dir, lay); err != nil {
		return err
	}
	return CheckServer(dir, lay, binary)
}
func CheckServer(dir string, lay Layout, binary string) error {
	if err := ValidateServerFiles(dir, lay); err != nil {
		return err
	}
	return xrayupdate.PrepareRestore(filepath.Join(dir, lay.Xray), binary)
}
