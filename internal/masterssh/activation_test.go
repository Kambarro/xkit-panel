package masterssh

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func TestSSHFreshPolicy(t *testing.T) {
	for _, reason := range []string{"ok", "timeout", "drift", "late-port", "lost-guard", "no-jail"} {
		t.Run(reason, func(t *testing.T) {
			f := trial(t)
			f.portPath += ".new"
			f.firewall = "public"
			r := &record{ID: newOwner(), Port: 22123, Peer: adminIP, Mode: "fresh", Snapshot: json.RawMessage(`{"x":1}`)}
			unlock, e := f.lock()
			if e != nil {
				t.Fatal(e)
			}
			e = f.arm(r)
			unlock()
			if e != nil {
				t.Fatal(e)
			}
			if reason == "no-jail" {
				f.denied = "jail"
			}
			if e = f.prepare(t.Context(), r); reason == "no-jail" {
				if e == nil || slices.Contains(f.trace, "prepare") {
					t.Fatal(f.trace)
				}
				return
			} else if e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(f.portPath); !os.IsNotExist(e) {
				t.Fatal("port published before proof")
			}
			if _, e = f.confirm(); e != nil {
				t.Fatal(e)
			}
			switch reason {
			case "timeout":
				f.nowAt = f.nowAt.Add(window)
			case "late-port":
				if e = os.WriteFile(f.portPath, []byte("9999\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "drift":
				f.denied = "commit"
			case "lost-guard":
				f.check = func(context.Context, int, string) error { return errors.New("watchdog lost") }
			}
			done, e := f.step(t.Context(), r.ID)
			if reason == "ok" {
				if !done || e != nil || !f.installed(22123) || f.firewall != "ready" {
					t.Fatal(done, e, f.trace)
				}
				return
			}
			if done || e == nil || f.installed(22123) || !slices.Equal(f.trace[len(f.trace)-2:], []string{"rollback", "restore"}) {
				t.Fatal(done, e, f.trace)
			}
			if reason == "late-port" && !f.installed(9999) {
				t.Fatal("foreign metadata overwritten")
			}
		})
	}
}
func TestSSHProofAfterDeadline(t *testing.T) {
	f := trial(t)
	f.begin(t)
	f.nowAt = f.nowAt.Add(5 * time.Minute)
	if _, e := f.confirm(); e == nil {
		t.Fatal("expired proof")
	}
}
