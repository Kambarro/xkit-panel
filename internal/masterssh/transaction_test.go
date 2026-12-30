package masterssh

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

const adminIP = "192.0.2.8"

// Model the firewall externally: it must stay public on 22 until a separate
// authenticated process provides the proof. A mere TCP check cannot commit.
type fixture struct {
	*manager
	nowAt    time.Time
	firewall string
	trace    []string
	denied   string
}

func trial(t *testing.T) *fixture {
	t.Helper()
	d := t.TempDir()
	f := &fixture{manager: &manager{dir: filepath.Join(d, "guard"), portPath: filepath.Join(d, "ssh_port")}, nowAt: time.Now(), firewall: "legacy"}
	if err := os.WriteFile(f.portPath, []byte("22123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.now = func() time.Time { return f.nowAt }
	f.boot = func() string { return "first" }
	f.check = func(ctx context.Context, p int, peer string) error {
		if p != 22123 || peer != adminIP || f.denied == "jail" {
			return errors.New("not protected")
		}
		return nil
	}
	f.listeners = func(p int, peer string) error {
		if p != 22123 || peer != adminIP {
			return errors.New("wrong listener scope")
		}
		return nil
	}
	f.start = func(id string) error {
		f.trace = append(f.trace, "watch")
		if f.denied == "watch" {
			return errors.New("absent")
		}
		return nil
	}
	f.proof = func(port int, peer string, since int64) error {
		if port != 22123 || peer != adminIP || since != f.nowAt.UnixNano() || f.denied == "proof" {
			return errors.New("wrong session")
		}
		return nil
	}
	f.restore = func(*record) error { f.trace = append(f.trace, "restore"); return nil }
	f.fire = func(ctx context.Context, op string, r *record) (policy, error) {
		if op != "inspect" {
			f.trace = append(f.trace, op)
		}
		switch op {
		case "prepare":
			f.firewall = "staged"
		case "commit":
			f.firewall = "ready"
		case "rollback":
			if f.denied != "rollback" {
				f.firewall = "legacy"
			}
		}
		if op == f.denied {
			return policy{}, errors.New("write failed")
		}
		return policy{Kind: f.firewall, Peer: adminIP, Snapshot: json.RawMessage(`{"source":"one"}`)}, nil
	}
	return f
}
func (f *fixture) begin(t *testing.T) string {
	t.Helper()
	v, e := f.inspect(t.Context(), 22123)
	if e != nil || v.State != "legacy" || v.Peer != adminIP || v.Stamp == "" {
		t.Fatalf("preview: %v %v", v, e)
	}
	if len(f.trace) != 0 {
		t.Fatal("inspect mutated")
	}
	id, e := f.beginLegacy(t.Context(), v)
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func TestSSHIndependentProof(t *testing.T) {
	f := trial(t)
	id := f.begin(t)
	if !slices.Equal(f.trace, []string{"watch", "prepare"}) || f.firewall != "staged" {
		t.Fatal(f.trace)
	}
	if done, e := f.step(t.Context(), id); done || e != nil {
		t.Fatal("committed prematurely")
	}
	f.denied = "proof"
	if _, e := f.confirm(); e == nil {
		t.Fatal("old session accepted")
	}
	if done, e := f.step(t.Context(), id); done || e != nil {
		t.Fatal("wrong proof committed")
	}
	f.denied = ""
	if _, e := f.confirm(); e != nil {
		t.Fatal(e)
	}
	if done, e := f.step(t.Context(), id); !done || e != nil {
		t.Fatalf("commit: %t %v", done, e)
	}
	if _, e := f.confirm(); e == nil {
		t.Fatal("replay")
	}
	if e := f.abort(id); e == nil || f.firewall != "ready" {
		t.Fatal("stale watchdog undid success")
	}
	v, e := f.inspect(t.Context(), 22123)
	if e != nil || v.State != "ready" || v.Peer != adminIP {
		t.Fatal(v, e)
	}
	if _, e = f.beginLegacy(t.Context(), v); e == nil || len(f.trace) != 3 {
		t.Fatal(f.trace)
	}
}
func TestSSHTransactionRollback(t *testing.T) {
	for _, why := range []string{"expiry", "boot", "cancel", "jail", "commit", "rollback"} {
		t.Run(why, func(t *testing.T) {
			f := trial(t)
			id := f.begin(t)
			if _, e := f.confirm(); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch why {
			case "expiry", "rollback":
				f.nowAt = f.nowAt.Add(5 * time.Minute)
			case "boot":
				f.boot = func() string { return "new" }
			case "cancel":
				cancel()
			}
			f.denied = why
			if _, e := f.step(ctx, id); e == nil {
				t.Fatal("missing rejection")
			}
			if why == "rollback" {
				if f.firewall != "staged" || slices.Contains(f.trace, "restore") {
					t.Fatal(f.trace)
				}
				return
			}
			if f.firewall != "legacy" || !slices.Contains(f.trace, "rollback") {
				t.Fatal(f.trace)
			}
		})
	}
}
func TestSSHTransactionRefusals(t *testing.T) {
	for _, why := range []string{"stamp", "port", "peer", "jail", "watch", "prepare"} {
		t.Run(why, func(t *testing.T) {
			f := trial(t)
			v, e := f.inspect(t.Context(), 22123)
			if e != nil {
				t.Fatal(e)
			}
			f.denied = why
			switch why {
			case "port":
				v.Port++
			case "peer":
				v.Peer = "192.0.2.6"
			case "stamp":
				v.Stamp = "invalid"
			}
			if _, e = f.beginLegacy(t.Context(), v); e == nil || f.firewall != "legacy" {
				t.Fatal(f.trace, e)
			}
			if why != "prepare" && slices.Contains(f.trace, "prepare") {
				t.Fatal(f.trace)
			}
		})
	}
}
func TestSSHOneConfirmation(t *testing.T) {
	f := trial(t)
	id := f.begin(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() { _, e := f.confirm(); results <- e })
	}
	wg.Wait()
	if (<-results == nil) == (<-results == nil) {
		t.Fatal("confirmation not unique")
	}
	if err := f.abort(id); err != nil {
		t.Fatal(err)
	}
}
