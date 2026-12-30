package masterssh

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSSHInstallerStageNames(t *testing.T) {
	f := trial(t)
	d := t.TempDir()
	if e := syscall.Removexattr(d, "system.posix_acl_default"); e != nil && e != syscall.ENODATA && e != syscall.ENOTSUP {
		t.Fatal(e)
	}
	cfg := filepath.Join(d, "sshd_config")
	stage := cfg + ".xkit.aB1x2Z"
	if e := os.Mkdir(stage, 0700); e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string]string{cfg: "Port 22\n", stage + "/original": "Port 22\n", stage + "/candidate": "Port 22123\nPort 22\n"} {
		if e := os.WriteFile(name, []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	r := &record{Port: 22123}
	if e := f.keepConfig(cfg, stage+"/original", stage+"/candidate", r); e != nil {
		t.Fatal(e)
	}
	if e := f.keepConfig(cfg, stage+"/original", cfg, r); e == nil {
		t.Fatal("wrong stage accepted")
	}
}
func TestSSHPolicyOwnerBoundBeforeArm(t *testing.T) {
	f := trial(t)
	orig := f.fire
	f.fire = func(ctx context.Context, op string, r *record) (policy, error) {
		p, e := orig(ctx, op, r)
		if e != nil {
			return p, e
		}
		if r.Mode != "audit" && !validID(r.ID) {
			return policy{}, errors.New("no owner")
		}
		stamp, _ := json.Marshal(map[string]string{"source": "one", "id": r.ID, "mode": r.Mode})
		if op == "inspect" {
			p.Snapshot = stamp
		} else if string(stamp) != string(r.Snapshot) {
			return policy{}, errors.New("snapshot was not bound to operation")
		}
		return p, nil
	}
	id := f.begin(t)
	if e := f.abort(id); e != nil {
		t.Fatal(e)
	}
}
