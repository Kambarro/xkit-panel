package masterssh

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSSHRejectArguments(t *testing.T) {
	for _, args := range [][]string{{"ssh-confirm", "yes"}, {"ssh-preflight", "22", "192.0.2.1"}, {"ssh-arm", "12345", "192.0.2.1"}, {"ssh-watch", "../../file"}, {"ssh-preflight", "10001", "127.0.0.1"}, {"ssh-preflight", "10001", "::ffff:192.0.2.1"}, {"ssh-abort", "022123", adminIP}, {"ssh-activate", "22123", ""}, {"ssh-activate", "22123", "fe80::1%eth0"}} {
		if !IsCommand(args[0]) || Command(args) == nil {
			t.Fatalf("unsafe or unrecognized command: %s", args[0])
		}
	}
	if IsCommand("status") || IsCommand("unrelated") {
		t.Fatal("claimed another command")
	}
}
func TestSSHForeignPortFile(t *testing.T) {
	f := trial(t)
	r := &record{Port: 22123, ID: "0123456789abcdef01234567"}
	if e := f.publishPort(r); e == nil {
		t.Fatal("replaced foreign ssh_port")
	}
	if e := f.removePort(r); e == nil || !f.installed(22123) {
		t.Fatal("removed foreign ssh_port")
	}
	f.portPath = filepath.Join(t.TempDir(), "ssh_port")
	if e := f.publishPort(r); e != nil || !f.installed(22123) {
		t.Fatal(e)
	}
	if e := f.removePort(r); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(f.portPath); !os.IsNotExist(e) {
		t.Fatal("metadata survived rollback")
	}
}
