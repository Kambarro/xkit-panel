package securityapi

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSSHJailReceipt(t *testing.T) {
	for _, scenario := range []string{"own", "foreign", "replaced", "missing", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			d := t.TempDir()
			p := filepath.Join(d, "xkit-sshd.local")
			w := filepath.Join(d, ".guard")
			body := masterJailBody("22123,22")
			if e := os.WriteFile(p, []byte(body), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Link(p, w); e != nil {
				t.Fatal(e)
			}
			switch scenario {
			case "foreign":
				if e := os.WriteFile(p, []byte(body+"# custom"), 0600); e != nil {
					t.Fatal(e)
				}
			case "replaced", "symlink":
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
				if scenario == "replaced" {
					if e := os.WriteFile(p, []byte(body), 0600); e != nil {
						t.Fatal(e)
					}
				} else if e := os.Symlink(w, p); e != nil {
					t.Fatal(e)
				}
			case "missing":
				if e := os.Remove(w); e != nil {
					t.Fatal(e)
				}
			}
			if ok := jailOwned(p, w, body); ok != (scenario == "own") {
				t.Fatal("wrong ownership decision")
			}
		})
	}
}
