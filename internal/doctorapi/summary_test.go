package doctorapi

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestDoctorTrustedNodeIdentity(t *testing.T) {
	a := agentDoctor(t)
	a.SSHNode = func(store.Node, string) (string, error) {
		return `[{"id":"bbr","name":"BBR","status":"warn","fixable":true},{"id":"custom","name":"custom","status":"error","fixable":true}]`, nil
	}
	got := agentResults(t, a)
	if got["bbr"].Fixable || got["custom"].Fixable {
		t.Error("agent enabled an unsupported operation")
	}
	for _, id := range []string{"ssh", "agent", "bbr", "custom"} {
		if got[id].NodeID != "edge" || got[id].Code != id || got[id].ID == "" {
			t.Fatal(id)
		}
	}
}
