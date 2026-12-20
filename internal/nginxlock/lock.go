// Package nginxlock serializes panel nginx writers with Recovery, which
// snapshots and restores the same file across panel restarts.
package nginxlock

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// Acquire before reading xkit-panel.conf; release after reload or rollback.
// A restarted panel can become healthy while Recovery still owns the job.
func Acquire() (func(), error) {
	db := (panelupdate.RecoveryConfig{DB: os.Getenv("XKIT_DB")}).Defaults().DB
	deadline := time.Now().Add(2 * time.Minute)
	for {
		release, err := panelupdate.AcquireJob(db)
		if err == nil {
			return release, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			return nil, fmt.Errorf("nginx: .restore.lock: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
