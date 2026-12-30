package masterssh

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestSSHRetryBusyRollback(t *testing.T) {
	for _, cause := range []string{"abort", "timeout", "commit"} {
		t.Run(cause, func(t *testing.T) {
			f := trial(t)
			id := f.begin(t)
			original := f.fire
			busy := true
			f.fire = func(ctx context.Context, op string, r *record) (policy, error) {
				if op == "rollback" && busy {
					return policy{}, syscall.EBUSY
				}
				return original(ctx, op, r)
			}
			switch cause {
			case "abort":
				if f.abort(id) == nil {
					t.Fatal("claimed rollback before release")
				}
			case "timeout":
				f.nowAt = f.nowAt.Add(window)
				if done, _ := f.tick(id); done {
					t.Fatal("guard retired with UFW busy")
				}
			case "commit":
				if _, e := f.confirm(); e != nil {
					t.Fatal(e)
				}
				f.denied = "commit"
				if _, e := f.step(t.Context(), id); e == nil {
					t.Fatal("claimed success after failed commit")
				}
			}
			r, e := f.load()
			if e != nil || !r.active() {
				t.Fatalf("transient lock abandoned: %s %v", r.Phase, e)
			}
			if _, e = f.confirm(); e == nil {
				t.Fatal("accepted proof while reverting")
			}
			busy = false
			if done, e := f.tick(id); !done || e != nil || f.firewall != "legacy" {
				t.Fatal(done, e, f.trace)
			}
			r, e = f.load()
			if e != nil || r.Phase != reverted {
				t.Fatal(r.Phase, e)
			}
		})
	}
}

func TestSSHWatchDoesNotBlockOnLease(t *testing.T) {
	f := trial(t)
	id := f.begin(t)
	f.nowAt = f.nowAt.Add(window)
	lock, e := os.Open(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		t.Fatal(e)
	}
	verdict := make(chan error, 1)
	go func() {
		done, e := f.tick(id)
		if done {
			e = errors.New("retired during contention")
		}
		verdict <- e
	}()
	select {
	case e := <-verdict:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(1500 * time.Millisecond):
		lock.Close()
		<-verdict
		t.Fatal("guard stuck on blocked writer")
	}
	if e = lock.Close(); e != nil {
		t.Fatal(e)
	}
	if done, e := f.tick(id); !done || e != nil || f.firewall != "legacy" {
		t.Fatal(done, e, f.trace)
	}
}

func TestSSHExpiredDuringReadback(t *testing.T) {
	f := trial(t)
	id := f.begin(t)
	if _, e := f.confirm(); e != nil {
		t.Fatal(e)
	}
	check := f.check
	f.check = func(ctx context.Context, p int, peer string) error {
		if f.firewall == "ready" {
			f.nowAt = f.nowAt.Add(window)
		}
		return check(ctx, p, peer)
	}
	if done, e := f.step(t.Context(), id); done || e == nil || f.firewall != "legacy" {
		t.Fatal("committed after deadline")
	}
}
