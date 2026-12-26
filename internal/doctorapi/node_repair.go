package doctorapi

import (
	"context"
	"errors"
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"strings"
)

// Start only a stopped service. Never rewrite a tunnel or restart active traffic.
const startNodeXray = `set -e
rc=0
state=$(systemctl is-active xray) || rc=$?
case "$rc:$state" in
  0:active) ;;
  3:inactive|3:failed)
    /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json >/dev/null
    systemctl start xray ;;
  *) exit 1 ;;
esac
systemctl is-active xray`

func (a *API) RestoreNode(ctx context.Context, n store.Node, code string) error {
	fail := errors.New("Результат не подтверждён. Проверьте ноду и журнал событий")
	if !n.Enabled || n.ID == "" || a.SSHNode == nil || ctx.Err() != nil {
		return fail
	}
	probe := func() string {
		token := a.agentToken(n.ID)
		out, err := a.SSHNode(n, agentDoctorScript(token, a.AgentPort))
		if err != nil || ctx.Err() != nil {
			return ""
		}
		checks := parseAgentChecks(strings.TrimSpace(out), token)
		if code == "agent" {
			if checks == nil {
				return "error"
			}
			return "ok"
		}
		for _, row := range checks {
			if row.ID == code {
				return row.Status
			}
		}
		return ""
	}
	switch code {
	case "agent", "xray":
		switch probe() {
		case "ok":
			return nil
		case "error":
		default:
			return fail
		}
		if code == "agent" {
			if a.InstallAgent == nil || a.InstallAgent(n) != nil {
				return fail
			}
		} else if out, err := a.SSHNode(n, startNodeXray); err != nil || strings.TrimSpace(out) != "active" {
			return fail
		}
		if probe() != "ok" {
			return fail
		}
	case "f2b":
		if a.CheckNodeSecurity == nil {
			return fail
		}
		check := func() (bool, bool) {
			v, e := a.CheckNodeSecurity(ctx, n.ID)
			return v.Protected, e == nil && v.Node == n.ID && v.SSHPort == n.SSHPort && v.RepairBlock == "" && ctx.Err() == nil
		}
		if ok, valid := check(); !valid {
			return fail
		} else if ok {
			return nil
		}
		if a.NodeCommand == nil {
			return fail
		}
		out, e := a.NodeCommand(ctx, n, securityapi.F2bSetupScript(n.SSHPort))
		if e != nil || !strings.HasSuffix("\n"+strings.TrimSpace(out), "\nF2B_OK") {
			return fail
		}
		if ok, valid := check(); !valid || !ok {
			return fail
		}
	default:
		return fail
	}
	return ctx.Err()
}
