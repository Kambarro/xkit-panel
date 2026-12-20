package nodesapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

const sitePendingPrefix = "site_migration_pending:"

// Only the operation ID and digests survive a master restart, never credentials.
type sitePending struct {
	ID, Node, Old, Candidate, Page string
}

func siteHash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func (n camoTarget) siteIdentity(previous string, ip netip.Addr) string {
	data, _ := json.Marshal([]any{n.id, n.name, n.host, n.ssh, n.port, n.transport, n.config, previous, ip.String()})
	return siteHash(data)
}

func (n camoTarget) pinSite(ctx context.Context, previous string, p sitePending, resolve camoResolver) (netip.Addr, error) {
	// On retry even an authenticated SSH endpoint may be a different node.
	var match func(netip.Addr) bool
	if p.ID != "" {
		match = func(ip netip.Addr) bool { return n.siteIdentity(previous, ip) == p.Node }
	}
	ip, _, err := n.pinResolved(ctx, resolve, match)
	if err != nil && p.ID != "" {
		return netip.Addr{}, errSitePending
	}
	return ip, err
}

func (a *API) siteIntent(ctx context.Context, id string) (string, sitePending, error) {
	var previous, marker string
	var p sitePending
	err := a.Store.DB().QueryRowContext(ctx, `SELECT n.last_good_cfg, CASE WHEN s.key IS NULL THEN '' ELSE s.value END
		FROM nodes n LEFT JOIN settings s ON s.key=? WHERE n.id=?`, sitePendingPrefix+id, id).Scan(&previous, &marker)
	if err != nil || marker != "" && (json.Unmarshal([]byte(marker), &p) != nil || p.value() != marker || !p.valid()) {
		return "", sitePending{}, errSitePending
	}
	return previous, p, nil
}

func (p sitePending) value() string {
	if p.ID == "" {
		return ""
	}
	b, _ := json.Marshal(p)
	return string(b)
}

var errSitePending = errors.New("миграция сайта не подтверждена; проверьте ноду и повторите подключение сайта для сверки")

var siteOpID = regexp.MustCompile(`^[A-Z2-7]{26,64}$`)
var siteDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (p sitePending) valid() bool {
	return siteDigest.MatchString(p.Node) && siteOpID.MatchString(p.ID) && siteDigest.MatchString(p.Old) &&
		(p.Candidate == "" && p.Page == "" || siteDigest.MatchString(p.Candidate) && siteDigest.MatchString(p.Page))
}

// A retry is read-only on the node. Never infer commit from a matching SNI:
// the worker checks the receipt and exact bytes under its publication lock.
func (a *API) reconcileSite(ctx context.Context, n camoTarget, previous, next string, p sitePending, ops siteMigrationOps) error {
	actual, err := ops.read(ctx, p)
	if err != nil {
		return errSitePending
	}
	digest := siteHash(actual)
	switch digest {
	case p.Old:
		if !n.matchesReality(actual, false) {
			return errSitePending
		}
	case p.Candidate:
		if !n.matchesReality(actual, true) || ops.verify(ctx, p.Page) != nil {
			return errSitePending
		}
	default:
		return errSitePending
	}
	if ops.probe(ctx) != nil {
		return errSitePending
	}
	actual, err = ops.read(ctx, p)
	if err != nil || siteHash(actual) != digest {
		return errSitePending
	}
	if digest == p.Old {
		if err = a.changeSitePending(ctx, n, previous, p, sitePending{}, "", nil); err != nil {
			return err
		}
		return errors.New("подтверждена прежняя конфигурация ноды; повторите подключение сайта")
	}
	return a.changeSitePending(ctx, n, previous, p, sitePending{}, next, actual)
}

// The vote may only advance our intent against the original node tuple. The
// final CAS publishes both configs and removes the intent in one transaction.
func (a *API) changeSitePending(ctx context.Context, n camoTarget, previous string, from, to sitePending, next string, actual []byte) error {
	tx, err := a.Store.DB().BeginTx(ctx, nil)
	if err != nil {
		return errSitePending
	}
	defer tx.Rollback()
	key := sitePendingPrefix + n.id
	matches := func(cfg, good string, marker sitePending) bool {
		var value string
		return tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM settings WHERE key=?),'')
			FROM nodes WHERE id=? AND enabled=1 AND name=? AND host=? AND ssh_port=? AND port=443 AND tunnel=? AND tunnel_cfg=? AND last_good_cfg=?`,
			key, n.id, n.name, n.host, n.ssh, n.transport, cfg, good).Scan(&value) == nil && value == marker.value()
	}
	if !matches(n.config, previous, from) {
		return errors.New("параметры ноды изменены, сохранение отменено")
	}
	exec := func(query string, args ...any) bool {
		result, e := tx.ExecContext(ctx, query, args...)
		if e != nil {
			return false
		}
		count, e := result.RowsAffected()
		return e == nil && count == 1
	}
	cfg, good := n.config, previous
	var ok bool
	switch {
	case from.ID == "":
		ok = exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE settings.value=''`, key, to.value())
	case to.ID != "":
		ok = exec(`UPDATE settings SET value=? WHERE key=? AND value=?`, to.value(), key, from.value())
	default:
		if next != "" {
			cfg, good = next, string(actual)
			if !exec(`UPDATE nodes SET tunnel_cfg=?,last_good_cfg=? WHERE id=?`, cfg, good, n.id) {
				return errSitePending
			}
		}
		ok = exec(`DELETE FROM settings WHERE key=? AND value=?`, key, from.value())
	}
	if !ok || !matches(cfg, good, to) || tx.Commit() != nil {
		return errSitePending
	}
	return nil
}
