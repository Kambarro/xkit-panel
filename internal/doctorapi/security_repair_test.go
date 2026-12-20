package doctorapi

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestDoctorSecurityRepair(t *testing.T) {
	for _, mode := range []string{"eligible", "ok", "wrong-node", "unmanaged"} {
		a := New(Deps{CheckNodeSecurity: func(_ context.Context, id string) (securityapi.NodeSecurity, error) {
			if mode == "wrong-node" {
				id = "different"
			}
			return securityapi.NodeSecurity{Node: id, UFW: securityapi.NodeFirewall{Repairable: mode != "unmanaged", OK: mode == "ok"}}, nil
		}})
		c := a.nodeSecurityChecks([]store.Node{{ID: "edge", Enabled: true}})
		if len(c) != 2 || c[0].Fixable || c[1].Fixable != (mode == "eligible") || c[1].Fixable && c[1].FixLabel == "" {
			t.Errorf("%s: %+v", mode, c)
		}
	}
}
