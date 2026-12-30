package store

import (
	"database/sql"
	"encoding/json"
	"net/netip"
	"slices"
)

// AWG changes the master's userspace resolver. Its vote cannot certify that
// the node's separate Xray configuration on disk has changed, or vice versa.
const exitDNSAWG = "exit_dns_awg_v1:"

func readAWGDNS(q dnsQuery, id string) (exitDNSReceipt, error) {
	var host string
	var created int64
	var value sql.NullString
	if id == "" || q.QueryRow(`SELECT n.host,n.created_at,s.value FROM nodes n LEFT JOIN settings s ON s.key=? WHERE n.id=?`, exitDNSAWG+id, id).Scan(&host, &created, &value) != nil {
		return exitDNSReceipt{}, errExitDNS
	}
	return readExitDNSReceipt(id, host, created, value)
}

func (s *Store) AWGDNSReceipt(id string) (applied, override []string, err error) {
	r, err := readAWGDNS(s.db, id)
	return r.Applied, r.Override, err
}

// ActivateAWGDNS runs under the node and live AWG gates, after the cold lookup.
func (s *Store) ActivateAWGDNS(id string, before ExitDNSPolicy, previous, priorOverride, override []string) error {
	applied := override
	if len(applied) == 0 {
		applied = before.Common
	}
	if err := ValidateExitDNS(applied); err != nil {
		return err
	}
	for _, ip := range applied {
		if addr, e := netip.ParseAddr(ip); e != nil || !addr.Is4() {
			return errExitDNS
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return errExitDNS
	}
	defer tx.Rollback()
	state, err := readExitDNS(tx)
	if err != nil {
		return err
	}
	r, err := readAWGDNS(tx, id)
	if err != nil {
		return err
	}
	if !before.equal(state.policy) || !slices.Equal(r.Applied, previous) || !slices.Equal(r.Override, priorOverride) {
		return ErrExitDNSConflict
	}
	var active bool
	if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM awg_cascades a JOIN nodes n ON a.node_id=n.id WHERE a.node_id=? AND a.enabled=1 AND n.enabled=1 AND n.health<>'provisioning')`, id).Scan(&active) != nil || !active {
		return ErrExitDNSConflict
	}
	r.Override = override
	r.Applied = applied
	data, err := json.Marshal(r)
	if err != nil {
		return errExitDNS
	}
	if _, err = tx.Exec(upsertSettingSQL, exitDNSAWG+id, string(data)); err != nil {
		return errExitDNS
	}
	saved, err := readAWGDNS(tx, id)
	if err != nil || saved.Identity != r.Identity || !slices.Equal(saved.Override, override) || !slices.Equal(saved.Applied, applied) {
		return errExitDNS
	}
	return tx.Commit()
}
