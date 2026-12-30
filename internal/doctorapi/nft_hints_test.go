package doctorapi

import (
	"context"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDoctorNFTReasons(t *testing.T) {
	for _, code := range []string{"f2b_nft_missing", "f2b_pending", "f2b_nft_absent", "f2b_bans", "f2b_action_failed", "f2b_port"} {
		t.Run(code, func(t *testing.T) {
			state := securityapi.Fail2banState{ServiceActive: true, Enabled: true, Running: true, JailActive: true, SSHPort: 22, PortMatch: true, RepairBlock: code, CurrentlyBanned: 1, Banned: []string{"192.0.2.5"}}
			a := New(Deps{CheckNodeSecurity: func(_ context.Context, id string) (securityapi.NodeSecurity, error) {
				return securityapi.NodeSecurity{Node: id, Fail2banState: state}, nil
			}})
			master := masterSecurityCheck(state)
			node := a.nodeSecurityChecks([]store.Node{{ID: "edge", Enabled: true, SSHPort: 22}})[0]
			for _, c := range []Check{master, node} {
				if c.Fixable || c.Repairable || c.Status == "ok" || c.RepairHint == nil || c.RepairHint.Code != code || c.RepairHint.RU == "" || c.RepairHint.EN == "" || strings.Contains(c.RepairHint.RU, "192.0.2.") {
					t.Errorf("%s: reason lost or unsafe repair: %+v", c.ID, c.RepairHint)
				}
			}
		})
	}
}
