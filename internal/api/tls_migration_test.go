package api

import (
	"os"
	"testing"
)

func TestTLSStartupReadOnly(t *testing.T) {
	// The old API split is part of the confirmed plan, never a new startup job.
	file := t.TempDir() + "/panel.conf"
	for _, old := range []string{nginxLegacy(), nginxPreWebroot(nginxLegacy())} {
		if err := os.WriteFile(file, []byte(old), 0600); err != nil {
			t.Fatal(err)
		}
		if err := resumeNginxAPI(file, nginxTestPrefix, nginxTestDomain, func(...string) error { t.Fatal("unsolicited reload"); return nil }); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(file)
		if err != nil || string(b) != old {
			t.Fatal("template changed on startup")
		}
		if _, e := os.Lstat(file + ".pre-api.bak"); !os.IsNotExist(e) {
			t.Fatal("new migration on startup")
		}
	}
}
