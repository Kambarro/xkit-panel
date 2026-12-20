package nodesapi

import (
	"context"
	"fmt"
	"time"
)

// MigrateLegacySSH is an explicit, per-node administrative operation. Never
// invoke it from automatic diagnostics, reinstallation or a site repair.
func (a *API) MigrateLegacySSH(id string) error {
	unlock, err := a.LockNodeChange(id)
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	n, err := a.camoNode(ctx, id)
	if err != nil {
		return err
	}
	if n.ssh != 22 || a.surveyRunning(id) {
		return fmt.Errorf("миграция доступна только для свободной ноды с SSH на 22")
	}
	var count int
	if e := a.Store.DB().QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE lower(host)=lower(?)`, n.host).Scan(&count); e != nil || count != 1 {
		return fmt.Errorf("неоднозначный адрес управления: смена порта отменена")
	}
	ip, raw, err := n.pin(ctx)
	if err != nil {
		return err
	}
	next := GenSSHPort(func(p int) bool { return p == n.port })
	if next == 0 {
		return fmt.Errorf("нет свободного SSH-порта")
	}
	meta := fmt.Sprintf(`{"node":%q}`, id)
	a.Store.AddEvent("node_ssh", "info", fmt.Sprintf("%s: проверка перехода SSH 22 → %d", n.name, next), meta)
	port, err := moveNodeSSHPinned(a.Store.DB(), id, "root", n.host, nodeSSHKey(), raw, next, panelHosts, 12*time.Second, ip.String())
	if err != nil {
		a.Store.AddEvent("node_ssh", "error", fmt.Sprintf("%s: %v", n.name, err), meta)
		return err
	}
	a.Store.AddEvent("node_ssh", "ok", fmt.Sprintf("%s: подтверждены SSH и Fail2ban на %d", n.name, port), meta)
	return nil
}
