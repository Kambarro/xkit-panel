package masterssh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A frozen CLI cannot run a Go deadline handler. A separate process limits
// each lock hold; fd 3 can target only this worker, even after PID reuse.
// Closing the pipe after unlocking disarms it. No SSH or panel PID lookup.
const leaseScript = `import os, select, signal, sys
signal.pidfd_send_signal(3, 0)
os.write(1, b'1')
if not select.select([0], [], [], float(sys.argv[1]))[0]:
    signal.pidfd_send_signal(3, signal.SIGKILL)
`

func writerLease(limit time.Duration) (func(), error) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return nil, err
	}
	self := os.NewFile(uintptr(fd), "ssh-worker")
	defer self.Close()
	in, stop, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer in.Close()
	ready, out, err := os.Pipe()
	if err != nil {
		stop.Close()
		return nil, err
	}
	defer ready.Close()
	cmd := exec.Command("/usr/bin/python3", "-IS", "-c", leaseScript, strconv.FormatFloat(limit.Seconds(), 'f', 3, 64))
	cmd.Stdin, cmd.Stdout, cmd.ExtraFiles = in, out, []*os.File{self}
	cmd.Env = []string{"LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	out.Close()
	if err != nil {
		stop.Close()
		return nil, err
	}
	release := func() { stop.Close(); _ = cmd.Wait() }
	var ack [1]byte
	if ready.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		release()
		return nil, errChanged
	}
	if _, err = io.ReadFull(ready, ack[:]); err != nil || ack[0] != '1' {
		release()
		return nil, errors.New("не удалось ограничить время блокировки SSH")
	}
	return release, nil
}

// The long-running panel must never take a worker lease. Use the same binary
// before DB startup and keep the preview evidence out of argv and the logs.
const MigrationWorker = "--ssh-migration-worker"

type migrationInput struct {
	Port        int
	Peer, Stamp string
}

func Migrate(ctx context.Context, v View) error {
	if v.State != "legacy" || !validPort(v.Port) || !validPeer(v.Peer) || v.Stamp == "" {
		return errChanged
	}
	payload, err := json.Marshal(migrationInput{v.Port, v.Peer, v.Stamp})
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", MigrationWorker)
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil {
		return errRollback
	}
	return nil
}

func RunMigrationWorker(in io.Reader) error {
	var input migrationInput
	b, e := io.ReadAll(io.LimitReader(in, 1025))
	if os.Geteuid() != 0 || e != nil || len(b) > 1024 || json.Unmarshal(b, &input) != nil || !validPeer(input.Peer) || !validPort(input.Port) || len(input.Stamp) != 64 {
		return errChanged
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	return runMigration(ctx, View{State: "legacy", Port: input.Port, Peer: input.Peer, Stamp: input.Stamp})
}
