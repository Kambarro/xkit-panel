package masterssh

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestSSHStepWhileProofBusy(t *testing.T) {
	f := trial(t)
	id := f.begin(t)
	unlock, e := f.lock()
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	if done, e := f.step(t.Context(), id); done || e != nil {
		t.Fatalf("worker quit during proof: %v", e)
	}
}

// Only a disposable child owns this synthetic transaction. The parent test
// and unrelated processes must survive even a permanently suspended writer.
func TestSSHStoppedWriter(t *testing.T) {
	if path := os.Getenv("XKIT_SSH_TEST_LEASE"); path != "" {
		m := host()
		m.dir = path
		m.lease = 400 * time.Millisecond
		release, e := m.lock()
		if e != nil {
			t.Fatal(e)
		}
		defer release()
		if e := syscall.Kill(os.Getpid(), syscall.SIGSTOP); e != nil {
			t.Fatal(e)
		}
		// A process-directed signal can be queued on another runtime thread.
		time.Sleep(6 * time.Second)
		t.Fatal("writer resumed")
	}
	f := trial(t)
	id := f.begin(t)
	f.nowAt = f.nowAt.Add(window)
	ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestSSHStoppedWriter$")
	cmd.Env = []string{"XKIT_SSH_TEST_LEASE=" + f.dir}
	var status *exec.ExitError
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	var st syscall.WaitStatus
	_, err := syscall.Wait4(cmd.Process.Pid, &st, syscall.WUNTRACED, nil)
	if err != nil || !st.Stopped() || st.StopSignal() != syscall.SIGSTOP {
		stop()
		_ = cmd.Wait()
		t.Fatal("writer not stopped", err, st)
	}
	if done, e := f.tick(id); done || e != nil {
		stop()
		_ = cmd.Wait()
		t.Fatal("watch did not respect pending writer", e)
	}
	if e := cmd.Wait(); !errors.As(e, &status) || ctx.Err() != nil || status.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("stalled lock owner not reaped by lease: %v %v", e, ctx.Err())
	}
	if done, e := f.tick(id); !done || e != nil || f.firewall != "legacy" {
		t.Fatal(done, e, f.trace)
	}
}
