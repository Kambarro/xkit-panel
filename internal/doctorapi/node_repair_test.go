package doctorapi

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestDoctorNodeOffers(t *testing.T) {
	a := agentDoctor(t)
	out := agentCurlError
	a.SSHNode = func(store.Node, string) (string, error) { return out, nil }
	a.CheckNodeSecurity = func(context.Context, string) (securityapi.NodeSecurity, error) {
		return securityapi.NodeSecurity{Node: "edge", Fail2banState: securityapi.Fail2banState{SSHPort: 31234}}, nil
	}
	if !agentResults(t, a)["agent"].Fixable {
		t.Error("missing agent repair on DOWN")
	}
	out = `[{"id":"xray","status":"error","name":"fake"}]`
	c := agentResults(t, a)["xray"]
	if !c.Fixable || c.Name != "Test: Xray" {
		t.Error("missing trusted Xray action")
	}
	if !a.nodeSecurityChecks([]store.Node{{ID: "edge", SSHPort: 31234, Enabled: true}})[0].Fixable {
		t.Fatal("missing security action")
	}
}
func TestDoctorNodeServiceVerification(t *testing.T) {
	a := agentDoctor(t)
	n := store.Node{ID: "edge", Host: "127.0.0.1", SSHPort: 31234, Enabled: true, Health: "down"}
	calls, installs := 0, 0
	out := agentCurlError
	a.SSHNode = func(got store.Node, script string) (string, error) {
		calls++
		if n.ID != got.ID || got.SSHPort != 31234 {
			t.Fatal("wrong node")
		}
		if script == startNodeXray {
			return "active", nil
		}
		return out, nil
	}
	a.InstallAgent = func(store.Node) error { installs++; return nil }
	if a.RestoreNode(t.Context(), n, "agent") == nil || installs != 1 {
		t.Fatal("accepted silent agent")
	}
	out = `[{"id":"xray","status":"error"}]`
	if a.RestoreNode(t.Context(), n, "xray") == nil {
		t.Fatal("accepted service without agent confirmation")
	}
	out = `[{"id":"xray","status":"ok"}]`
	if a.RestoreNode(t.Context(), n, "xray") != nil {
		t.Fatal("healthy service")
	}
	n.Enabled = false
	before := calls
	if a.RestoreNode(t.Context(), n, "agent") == nil || calls != before {
		t.Fatal("disabled")
	}
}
