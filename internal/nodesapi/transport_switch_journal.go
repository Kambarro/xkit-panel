package nodesapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// Share the existing exclusion slot with CAMO migration. Its reader rejects
// unknown formats. Keep the old credentials in nodes until a proven commit.
const switchPrefix = "switch:1:"

var errSwitchPending = errors.New("смена транспорта не подтверждена: проверьте ноду, мастер, HTTPS и UFW; повторите сверку при запуске панели")

type switchIntent struct {
	Op, Node, Old, Rules, Page, Peer, Master, Out, Next string
	Transport                                           tunnel.Transport
	Port, MTU, Position                                 int
	Share                                               bool
	Candidate, NewRules                                 string
}

func switchHash(v any) string        { b, _ := json.Marshal(v); return siteHash(b) }
func (p switchIntent) value() string { b, _ := json.Marshal(p); return switchPrefix + string(b) }
func (p switchIntent) valid() bool {
	if !siteOpID.MatchString(p.Op) || p.Port < 1 || p.Port > 65535 || p.Transport.PortProtocol() == "" || p.Transport == "awg" || p.Share && (p.Port != 443 || realityNetwork(string(p.Transport)) == "") {
		return false
	}
	for _, d := range []string{p.Node, p.Old, p.Rules, p.Peer, p.Master, p.Out, p.Next} {
		if !siteDigest.MatchString(d) {
			return false
		}
	}
	return (p.Page == "" || siteDigest.MatchString(p.Page)) && (p.Candidate == "" && p.NewRules == "" || siteDigest.MatchString(p.Candidate) && siteDigest.MatchString(p.NewRules))
}

// Check the node and operation together, including writers which don't take
// the in-process maintenance lock. Never restore a whole node row or master.
func (s *switchState) matches(ctx context.Context, tx *sql.Tx, marker string) bool {
	n := s.n
	var current, def, path string
	var mtu int
	err := tx.QueryRowContext(ctx, `SELECT
 CASE WHEN j.key IS NULL THEN '' ELSE j.value END, n.mtu,
 COALESCE((SELECT value FROM settings WHERE key='mtu_default_node'),''),
 COALESCE((SELECT value FROM settings WHERE key='node_path_v1:'||n.id),'{"Mode":"legacy"}')
 FROM nodes n LEFT JOIN settings j ON j.key=?
 WHERE n.id=? AND n.name=? AND n.host=? AND n.ssh_port=? AND n.enabled=1 AND n.health<>'provisioning'
 AND n.port=? AND n.tunnel=? AND n.tunnel_cfg=? AND n.last_good_cfg=?
 AND NOT EXISTS (SELECT 1 FROM awg_cascades WHERE node_id=n.id AND enabled=1)
 AND NOT EXISTS (SELECT 1 FROM nodes other WHERE other.id<>n.id AND lower(other.host)=lower(n.host))`, sitePendingPrefix+n.id, n.id, n.name, n.host, n.ssh, n.port, n.transport, n.config, s.good).Scan(&current, &mtu, &def, &path)
	if mtu < store.MTUMin || mtu > store.MTUMax {
		mtu, _ = strconv.Atoi(def)
		if mtu < store.MTUMin || mtu > store.MTUMax {
			mtu = store.MTUDefault
		}
	}
	var route struct{ Mode string }
	return err == nil && current == marker && mtu == s.mtu && json.Unmarshal([]byte(path), &route) == nil && route.Mode == "legacy"
}

func (a *API) changeSwitch(ctx context.Context, s *switchState, from, to string) error {
	tx, e := a.Store.DB().BeginTx(ctx, nil)
	if e != nil {
		return errSwitchPending
	}
	defer tx.Rollback()
	if !s.matches(ctx, tx, from) {
		return errSwitchPending
	}
	key := sitePendingPrefix + s.n.id
	var r sql.Result
	if to == "" {
		r, e = tx.ExecContext(ctx, `DELETE FROM settings WHERE key=? AND value=?`, key, from)
	} else {
		r, e = tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE settings.value=?`, key, to, from)
	}
	if e != nil {
		return errSwitchPending
	}
	if count, e := r.RowsAffected(); e != nil || count != 1 || !s.matches(ctx, tx, to) || tx.Commit() != nil {
		return errSwitchPending
	}
	return nil
}

// Exercise the exact UPDATE (including constraints and triggers) before the
// vote, but don't pin SQLite's sole connection over SSH. Publish atomically
// with removal of this exact intent only after checking the remote receipt.
func (a *API) saveSwitch(ctx context.Context, s *switchState, p switchIntent, next camoTarget, good string, publish bool) error {
	failed := errors.New("запись параметров туннеля не подтверждена")
	tx, e := a.Store.DB().BeginTx(ctx, nil)
	if e != nil {
		return failed
	}
	defer tx.Rollback()
	if next.id != s.n.id || next.host != s.n.host || next.ssh != s.n.ssh || next.name != s.n.name || next.port != p.Port || next.transport != string(p.Transport) ||
		!s.matches(ctx, tx, p.value()) || siteHash([]byte(good)) != p.Candidate || siteHash([]byte(next.config)) != p.Next {
		return failed
	}
	r, e := tx.ExecContext(ctx, `UPDATE nodes SET port=?,tunnel=?,tunnel_cfg=?,last_good_cfg=? WHERE id=?`, next.port, next.transport, next.config, good, s.n.id)
	if e != nil {
		return failed
	}
	after := *s
	after.n, after.good = next, good
	if count, e := r.RowsAffected(); e != nil || count != 1 || !after.matches(ctx, tx, p.value()) {
		return failed
	}
	if !publish {
		return tx.Rollback()
	}
	r, e = tx.ExecContext(ctx, `DELETE FROM settings WHERE key=? AND value=?`, sitePendingPrefix+s.n.id, p.value())
	if e != nil {
		return failed
	}
	if count, e := r.RowsAffected(); e != nil || count != 1 || !after.matches(ctx, tx, "") || tx.Commit() != nil {
		return failed
	}
	return nil
}

func (a *API) currentSwitch(ctx context.Context, s *switchState, p switchIntent) (map[string]any, error) {
	raw, err := a.masterSnapshot()
	ob, e := tunnel.ReadMasterOutbound(raw, s.n.id)
	if err != nil || e != nil || ob == nil {
		return nil, errSwitchPending
	}
	tx, e := a.Store.DB().BeginTx(ctx, nil)
	if e != nil {
		return nil, errSwitchPending
	}
	defer tx.Rollback()
	if !s.matches(ctx, tx, p.value()) {
		return nil, errSwitchPending
	}
	return ob, nil
}

func (a *TransportSwitch) RecoverTransportSwitches(ctx context.Context) error {
	rows, e := a.Store.DB().QueryContext(ctx, `SELECT key,value FROM settings WHERE key GLOB ? AND value GLOB 'switch:*'`, sitePendingPrefix+"*")
	if e != nil {
		return errSwitchPending
	}
	defer rows.Close()
	intents := map[string]string{}
	for rows.Next() {
		var key, v string
		if rows.Scan(&key, &v) != nil {
			return errSwitchPending
		}
		intents[strings.TrimPrefix(key, sitePendingPrefix)] = v
	}
	if rows.Err() != nil {
		return errSwitchPending
	}
	var result error
	for id, value := range intents {
		unlock, e := lockMaintenance(id)
		if e != nil {
			result = errSwitchPending
			continue
		}
		limited, cancel := context.WithTimeout(ctx, 75*time.Second)
		if a.recoverSwitch(limited, id, value) != nil {
			result = errSwitchPending
		}
		cancel()
		unlock()
	}
	return result
}

func (a *TransportSwitch) recoverSwitch(ctx context.Context, id, value string) error {
	var p switchIntent
	if json.Unmarshal([]byte(strings.TrimPrefix(value, switchPrefix)), &p) != nil || !p.valid() || p.value() != value {
		return errSwitchPending
	}
	n, e := a.camoNode(ctx, id)
	if e != nil {
		return errSwitchPending
	}
	s := &switchState{n: n, mtu: p.MTU, site: p.Page != "", inv: switchInventory{Config: p.Old, Page: p.Page}}
	if a.Store.DB().QueryRowContext(ctx, `SELECT last_good_cfg FROM nodes WHERE id=?`, id).Scan(&s.good) != nil {
		return errSwitchPending
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", n.host)
	if e != nil || len(ips) != 1 || !ips[0].IsGlobalUnicast() || ips[0].Zone() != "" {
		return errSwitchPending
	}
	s.ip = ips[0].Unmap()
	if n.siteIdentity(s.good, s.ip) != p.Node {
		return errSwitchPending
	}
	var tc struct{ PrivateKey string }
	if json.Unmarshal([]byte(n.config), &tc) != nil || realityNetwork(n.transport) != "" && tc.PrivateKey == "" {
		return errSwitchPending
	}
	prior := a.paramsFromCfg(n.transport, n.host, n.port, n.config)
	prior.MTU = p.MTU
	s.sni, s.uuid = prior.SNI, prior.UUID
	if s.sni == "" {
		s.sni = n.host
	}
	old, e := prior.MasterOutbound(n.id)
	if e != nil || switchHash(old) != p.Master {
		return errSwitchPending
	}
	// An outbound restored at index zero can silently replace the default
	// route. Reconstruct only its original position, never a stale file.
	raw, e := a.masterSnapshot()
	var master map[string]any
	if e != nil || json.Unmarshal(raw, &master) != nil {
		return errSwitchPending
	}
	items, _ := master["outbounds"].([]any)
	items = slices.DeleteFunc(items, func(item any) bool { ob, _ := item.(map[string]any); return ob["tag"] == id })
	if p.Position < 0 || p.Position > len(items) {
		return errSwitchPending
	}
	master["outbounds"] = slices.Insert(items, p.Position, any(old))
	s.master, _ = json.Marshal(master)
	if _, err := a.currentSwitch(ctx, s, p); err != nil {
		return err
	}
	_, err := a.resolveSwitch(ctx, s, p, nil, true)
	return err
}
