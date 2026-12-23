package nodesapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// SiteMigrationPending must fail closed even when a settings read fails.
// Treat malformed or unknown decisions as pending, never as an implicit abort.
func SiteMigrationPending(st *store.Store, id string) bool {
	if st == nil || st.DB() == nil || id == "" {
		return true
	}
	var pending bool
	err := st.DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM settings WHERE key=? AND (value IS NULL OR value<>''))`, sitePendingPrefix+id).Scan(&pending)
	return err != nil || pending
}

// LockNodeChange serializes ordinary writes with a site migration. Only the
// migration itself can reconcile a durable decision left by a previous process.
func (a *API) LockNodeChange(id string) (func(), error) {
	unlock, err := lockMaintenance(id)
	if err != nil {
		return nil, err
	}
	if SiteMigrationPending(a.Store, id) {
		unlock()
		return nil, errors.New("сначала подтвердите результат миграции сайта или смены транспорта ноды")
	}
	return unlock, nil
}

// CheckMasterCamo checks the expected file, not just any 200 from a fallback.
func (a *API) CheckMasterCamo(domain string) (string, string) {
	if !camoDomainOK(domain) {
		return "warn", "для проверки HTTPS нужен домен мастера"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := verifyMasterSite(ctx, domain, net.JoinHostPort(domain, "443"), camoSourceDir(), nil); err != nil {
		return "error", err.Error()
	}
	return "ok", "HTTPS: сертификат и содержимое CAMO проверены"
}

func verifyMasterSite(ctx context.Context, domain, addr, root string, cfg *tls.Config) error {
	invalid := errors.New("не подтверждён локальный index.html мастера")
	path := filepath.Join(root, "index.html")
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() >= 64<<20 {
		return invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return invalid
	}
	defer f.Close()
	if opened, e := f.Stat(); e != nil || !os.SameFile(fi, opened) {
		return invalid
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, 64<<20)); e != nil || n != fi.Size() {
		return invalid
	}
	return verifyCamoHTTPS(ctx, domain, addr, fmt.Sprintf("%x", h.Sum(nil)), cfg)
}

// A repair is not a transport migration. Record ownership without changing
// the endpoint or SNI of a running pre-upgrade tunnel.
func (a *API) rememberSite(ctx context.Context, n camoTarget) error {
	var info struct {
		SiteName    string
		SiteManaged bool
	}
	if json.Unmarshal([]byte(n.config), &info) != nil || info.SiteName != "" || info.SiteManaged || !strings.HasPrefix(strings.TrimSpace(n.config), "{") {
		return nil
	}
	res, err := a.Store.DB().ExecContext(ctx, `UPDATE nodes SET tunnel_cfg=json_set(tunnel_cfg,'$.siteManaged',json('true')) WHERE id=? AND enabled=1 AND host=? AND ssh_port=? AND port=? AND tunnel=? AND tunnel_cfg=?`, n.id, n.host, n.ssh, n.port, n.transport, n.config)
	if err == nil {
		if count, e := res.RowsAffected(); e == nil && count == 1 {
			return nil
		}
	}
	return errors.New("сайт опубликован, но не подтверждена запись настроек ноды; запустите проверку")
}

// The site belongs to the node, not to an IP family or a particular inbound.
func inheritSite(p *tunnel.Params, raw string) bool {
	var tc struct {
		SiteName    string
		LegacySNI   bool
		SiteManaged bool
	}
	if !camoDomainOK(p.Host) || json.Unmarshal([]byte(raw), &tc) != nil {
		return false
	}
	if strings.EqualFold(tc.SiteName, p.Host) {
		p.SiteName, p.LegacySNI = strings.ToLower(p.Host), tc.LegacySNI
	}
	// A verified standalone site does not authorize changing the tunnel.
	return tc.SiteManaged || p.SiteName != ""
}
func recordSite(tc map[string]any, p tunnel.Params) {
	if p.SiteName != "" {
		tc["siteName"], tc["legacySNI"] = p.SiteName, p.LegacySNI
	}
}

func (a *API) checkTransportSite(id string, managed bool) error {
	if !managed {
		return nil
	}
	if status, detail := a.CheckNodeCamo(context.Background(), id); status != "ok" {
		return fmt.Errorf("не подтверждён сайт ноды: %s", detail)
	}
	return nil
}
