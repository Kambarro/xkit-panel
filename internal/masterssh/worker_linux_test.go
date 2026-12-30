package masterssh

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSSHStoppedFirewallNamespace(t *testing.T) {
	// Use the namespace init as subreaper so we can verify both exit signals.
	runSSHNamespace(t, 1, `exec /run/check -test.v -test.run '^TestSSHStoppedFirewallChild$'`)
}

func TestSSHStoppedFirewallChild(t *testing.T) {
	if os.Args[0] != "/run/check" {
		t.Skip("namespace child")
	}
	if os.Getppid() == 1 {
		m := &manager{dir: "guard", lease: time.Second}
		release, err := m.lock()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		firewallScript = `import fcntl, os, signal
with open('ufw.lock', 'a') as lock:
    fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.kill(os.getpid(), signal.SIGSTOP)`
		_, err = firewallOperation(t.Context(), "prepare", &record{})
		t.Fatal("firewall returned before lease", err)
	}
	if os.Getpid() != 1 {
		t.Fatal("expected isolated PID namespace")
	}
	f := trial(t)
	id := f.begin(t)
	f.nowAt = f.nowAt.Add(window)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/run/check", "-test.run=^TestSSHStoppedFirewallChild$")
	cmd.Dir = filepath.Dir(f.dir)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	lock, err := os.Create(cmd.Dir + "/ufw.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var owner syscall.Flock_t
	for {
		owner = syscall.Flock_t{Type: syscall.F_WRLCK}
		if err = syscall.FcntlFlock(lock.Fd(), syscall.F_GETLK, &owner); err != nil {
			t.Fatal(err)
		}
		if owner.Type == syscall.F_WRLCK {
			b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", owner.Pid))
			if strings.Contains(string(b), "State:\tT") && strings.Contains(string(b), fmt.Sprintf("PPid:\t%d\n", cmd.Process.Pid)) {
				break
			}
		}
		if ctx.Err() != nil {
			t.Fatal("Python did not stop with the test lock")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err = cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	var st syscall.WaitStatus
	if _, err = syscall.Wait4(cmd.Process.Pid, &st, syscall.WUNTRACED, nil); err != nil || st.StopSignal() != syscall.SIGSTOP {
		t.Fatal("writer not stopped", err, st)
	}
	if done, e := f.tick(id); done || e != nil {
		t.Fatal("guard bypassed writer", e)
	}
	if err = cmd.Wait(); err == nil || ctx.Err() != nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("writer not killed by lease", err)
	}
	for {
		pid, e := syscall.Wait4(int(owner.Pid), &st, syscall.WNOHANG, nil)
		if e != nil || ctx.Err() != nil {
			t.Fatal("Python lock holder survived writer lease", e, ctx.Err())
		}
		if pid != 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st.Signal() != syscall.SIGKILL {
		t.Fatal("unexpected Python exit", st)
	}
	if err = syscall.FcntlFlock(lock.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK}); err != nil {
		t.Fatal("test lock still busy", err)
	}
	if done, e := f.tick(id); !done || e != nil || f.firewall != "legacy" {
		t.Fatal("guard failed to roll back", e)
	}
}

func TestSSHInterruptedArmNamespace(t *testing.T) {
	runSSHNamespace(t, 1, `
mkdir -p /etc/systemd/system /var/lib
mount --bind /usr/bin/true /usr/bin/systemctl
exec /run/check -test.v -test.run '^TestSSHInterruptedArmChild$'`)
}

func TestSSHWatchBinaryChild(t *testing.T) {
	if os.Args[0] != guardBinary || os.Getppid() != 1 {
		t.Skip("namespace guard")
	}
	id := os.Getenv("WATCH_ID")
	fmt.Println(id)
	if err := Command([]string{"ssh-watch", id}); err != nil {
		t.Fatal(err)
	}
}

func TestSSHInterruptedArmChild(t *testing.T) {
	if os.Args[0] != "/run/check" {
		t.Skip("namespace child")
	}
	f := trial(t)
	f.dir = guardDir
	if os.Getppid() == 1 {
		f.start = func(id string) error {
			if err := startWatch(id); err != nil {
				return err
			}
			fmt.Println(id)
			time.Sleep(10 * time.Second) // Await cancellation before acknowledging readiness.
			return errChanged
		}
		f.begin(t)
		t.Fatal("worker was not cancelled")
	}
	if os.Getpid() != 1 {
		t.Fatal("expected isolated PID namespace")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/run/check", "-test.run=^TestSSHInterruptedArmChild$")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var id string
	if _, err = fmt.Fscanln(out, &id); err != nil || !validID(id) {
		t.Fatal("worker did not reach watchdog startup", err, id)
	}
	startGuard := func() *exec.Cmd {
		guard := exec.CommandContext(t.Context(), guardBinary, "-test.run=^TestSSHWatchBinaryChild$")
		guard.Env = append(os.Environ(), "WATCH_ID="+id)
		pipe, e := guard.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e := guard.Start(); e != nil {
			t.Fatal(e)
		}
		var ready string
		if _, e := fmt.Fscanln(pipe, &ready); e != nil || ready != id {
			t.Fatal("guard did not start", ready, e)
		}
		return guard
	}
	guard := startGuard()
	if done, e := f.tick(id); done || e != nil {
		t.Fatal("guard retired before arm unlocked", e)
	}
	cancel()
	if err = cmd.Wait(); err == nil || ctx.Err() != context.Canceled || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("worker not killed on cancellation", err)
	}
	if r, e := f.load(); e != nil || r.Phase != "" {
		t.Errorf("orphaned journal: %+v %v", r, e)
	}
	if err := guard.Wait(); err != nil {
		t.Fatal("guard did not retire without a journal", err)
	}
	if _, e := os.Lstat(guardBinary); !os.IsNotExist(e) {
		t.Errorf("guard binary left after SIGKILL before publication: %v", e)
	}
	for _, replacement := range []string{"copy", "symlink"} {
		unlock, err := f.lock()
		if err != nil {
			t.Fatal(err)
		}
		id = newOwner()
		if err := startWatch(id); err != nil {
			t.Fatal(err)
		}
		guard = startGuard()
		if replacement == "copy" {
			err = startWatch(newOwner())
		} else if err = os.Rename(guardBinary, guardBinary+".old"); err == nil {
			err = os.Symlink(guardBinary+".old", guardBinary)
		}
		if err != nil {
			t.Fatal(err)
		}
		before, err := os.Lstat(guardBinary)
		unlock()
		if e := guard.Wait(); e != nil || err != nil {
			t.Fatal("guard failed", replacement, e, err)
		}
		if after, e := os.Lstat(guardBinary); e != nil || !os.SameFile(before, after) {
			t.Fatal("guard removed replacement", replacement, e)
		}
	}
	// A previous rolled-back receipt also survives an unpublished arm.
	if err := f.save(&record{ID: newOwner(), Phase: reverted, Mode: "legacy", Port: 22123, Peer: adminIP}); err != nil {
		t.Fatal(err)
	}
	id = newOwner()
	if err := startWatch(id); err != nil {
		t.Fatal(err)
	}
	if err := startGuard().Wait(); err != nil {
		t.Fatal(err)
	}
	if _, e := os.Lstat(guardBinary); !os.IsNotExist(e) {
		t.Errorf("unpublished guard binary left after retry: %v", e)
	}
	f.start = startWatch
	next := f.begin(t)
	// A delayed old unit can even start from the new owner's executable.
	if err := startGuard().Wait(); err != nil {
		t.Fatal(err)
	}
	if r, e := f.load(); e != nil || r.ID != next || !r.active() {
		t.Fatal("new transaction lost", r, e)
	}
	if _, e := os.Lstat(guardBinary); e != nil {
		t.Fatal("new owner's binary removed", e)
	}
	if done, e := f.tick(next); done || e != nil {
		t.Fatal("new guard retired after arm", e)
	}
	t.Log("SIGKILL before journal: checked self-cleanup, copy, symlink, previous receipt and active successor")
}
