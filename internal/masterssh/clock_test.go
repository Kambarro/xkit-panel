package masterssh

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestSSHHostUsesBootClock(t *testing.T) {
	var start, end unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &start); err != nil {
		t.Fatal(err)
	}
	now := host().now().UnixNano()
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &end); err != nil {
		t.Fatal(err)
	}
	if now < start.Nano() || now > end.Nano() {
		t.Fatal("transaction timestamps must be comparable to sshd start times, not wall time")
	}
}
