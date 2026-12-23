package api

import (
	"os"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
)

func fleetReadyServer(t *testing.T) *Server {
	t.Helper()
	s := NewServer(testStoreAPI(t), startHy2Server(t, os.Getenv("XKIT_XRAY_BIN")), "test", "test.local")
	s.SetController(balancer.NewController(s.store, s.xray))
	if !s.fleetMasterReady(t.Context()) {
		t.Fatal("healthy master with no clients rejected")
	}
	return s
}

func TestFleetReadyRequiresCheckedRouting(t *testing.T) {
	s := fleetReadyServer(t)
	if err := s.store.SetSetting("always_rules", "{"); err != nil {
		t.Fatal(err)
	}
	if s.ctrl.RulesMissing(t.Context()) {
		t.Fatal("unknown routing must not trigger watch repair")
	}
	if s.fleetMasterReady(t.Context()) {
		t.Fatal("routing read error accepted as healthy")
	}
	s.ctrl = nil
	if s.fleetMasterReady(t.Context()) {
		t.Fatal("missing controller bypassed routing check")
	}
}
