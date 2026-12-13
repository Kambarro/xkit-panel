package nodesapi

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xrayupdate"
)

func TestNodeXrayUpdateUsesSharedVerifiedTransaction(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNode(store.Node{ID: "fixture", Name: "Fixture", Host: "node.example.test", Country: "NL", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	capture := filepath.Join(d, "remote-command")
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	ssh := "#!" + py + "\nimport os,sys\nwith open(os.environ['CAPTURE_REMOTE'],'w') as f:f.write(sys.argv[-1])\nprint('x86_64' if sys.argv[-1]=='uname -m' else '2.0.0')\n"
	if err := os.WriteFile(filepath.Join(d, "ssh"), []byte(ssh), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	t.Setenv("CAPTURE_REMOTE", capture)
	a := New(st)
	a.ValidVersion = func(v string) bool { return v == "2.0.0" }
	a.XrayPinned = "2.0.0"
	w := httptest.NewRecorder()
	a.Update(w, httptest.NewRequest("POST", "/api/nodes/update", strings.NewReader(`{"id":"fixture","component":"xray","version":"2.0.0"}`)))
	if w.Code != 200 {
		t.Fatalf("HTTP=%d: %s", w.Code, w.Body.String())
	}
	got, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	want, err := xrayupdate.Script("2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatal("node updater does not execute the shared checksum/config-test/atomic-rollback transaction")
	}
}
