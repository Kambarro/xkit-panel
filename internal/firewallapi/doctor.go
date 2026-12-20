package firewallapi

import (
	"github.com/kambarro/xkit-panel/internal/doctorapi"
	"github.com/kambarro/xkit-panel/internal/firewall"
)

// Сайт проверяем независимо от inbounds, в том числе при UDP на 443.
// Автоматика протоколов не добавляет правила сайта сама.
func includeSite(needed map[int]string) {
	for _, p := range []int{80, 443} {
		switch needed[p] {
		case "":
			needed[p] = "tcp"
		case "udp":
			needed[p] = firewall.Both
		}
	}
}

func (a *API) Checks() []doctorapi.Check {
	checks := []doctorapi.Check{
		{ID: "ufw", Name: "Firewall (UFW)"},
		{ID: "ufw-http", Name: "UFW · сайт HTTP 80/tcp"},
		{ID: "ufw-https", Name: "UFW · сайт HTTPS 443/tcp"},
	}
	needed, ssh, err := a.plan()
	var state firewall.Snapshot
	if err == nil {
		state, err = firewall.Inspect()
	}
	if err != nil {
		for i := range checks {
			checks[i].Status = "warn"
			checks[i].Detail = err.Error()
		}
		return checks
	}
	includeSite(needed)
	summary := &checks[0]
	summary.Status, summary.Detail = "ok", "UFW активен, правила соответствуют портам сайта и протоколов"
	if safe, issue := state.Audit(needed, ssh); issue != nil {
		summary.Status, summary.Detail = "warn", issue.Error()
		if safe {
			summary.Fixable, summary.FixLabel = true, "Синхронизировать UFW"
		}
	}
	for i, p := range []int{80, 443} {
		c := &checks[i+1]
		c.Status, c.Detail = "ok", "Разрешён входящий TCP"
		if _, issue := state.Check(p, "tcp"); issue != nil {
			c.Status, c.Detail = "warn", issue.Error()
		}
	}
	return checks
}
