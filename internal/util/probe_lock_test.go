package util

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestProbeLockBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		mu.Lock()
		start := time.Now()
		if LockProbe(t.Context(), &mu) || time.Since(start) > 250*time.Millisecond {
			t.Fatal("stuck writer")
		}
		ctx, stop := context.WithTimeout(t.Context(), 15*time.Millisecond)
		defer stop()
		start = time.Now()
		if LockProbe(ctx, &mu) || time.Since(start) > 15*time.Millisecond {
			t.Fatal("deadline overrun")
		}
		mu.Unlock()
		stop()
		if LockProbe(ctx, &mu) {
			t.Fatal("acquired after cancellation")
		}
		if !mu.TryLock() {
			t.Fatal("leaked lock")
		}
		mu.Unlock()
	})
}
