package util

import (
	"context"
	"sync"
	"time"
)

// LockProbe tolerates a short control-plane collision without blocking a
// worker behind maintenance. Retry only the lock, never the network operation.
func LockProbe(ctx context.Context, mu *sync.Mutex) bool {
	end, bounded := ctx.Deadline()
	for _, ms := range [...]int{0, 5, 10, 20, 40, 60, 80} {
		if ms > 0 {
			delay := time.Duration(ms) * time.Millisecond
			if bounded && time.Until(end) <= delay {
				return false
			}
			select {
			case <-ctx.Done():
				return false
			case <-time.After(delay):
			}
		}
		if ctx.Err() != nil || (bounded && !time.Now().Before(end)) {
			return false
		}
		if mu.TryLock() {
			return true
		}
	}
	return false
}
