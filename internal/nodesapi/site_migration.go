package nodesapi

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"reflect"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

//go:embed camo_xray.py
var migrationWorker string

const migrationEntry = `if __name__ == "__main__":`

// Only the confirmed migration embeds the Xray writer. Plain repair cannot call it.
func siteMigrationProgram(network, digest, operation string) string {
	hook := migrationWorker + fmt.Sprintf("\nmigration_prepare = lambda domain, undo: prepare_reality(domain, %q, %q, undo, %q)\n", network, digest, operation)
	return strings.Replace(camoWebProgram, migrationEntry, hook+migrationEntry, 1)
}

func siteOutcomeProgram() string {
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	return web + migrationWorker + "\nsys.stdout.buffer.write(reality_outcome(*sys.argv[1:]))\n"
}

func realityNetwork(tr string) string {
	switch tr {
	case "tcp-reality", "tcp", "reality":
		return "tcp"
	case "xhttp-reality", "xhttp":
		return "xhttp"
	}
	return ""
}

func (n camoTarget) sharedSite() bool {
	if n.port != 443 || realityNetwork(n.transport) == "" || !camoDomainOK(n.host) {
		return false
	}
	var cfg struct {
		SiteName string `json:"siteName"`
	}
	return json.Unmarshal([]byte(n.config), &cfg) == nil && strings.EqualFold(cfg.SiteName, n.host)
}

// 2.1.0 is the compatibility baseline. It preserves a confirmed shared site
// and blocks changes during an unresolved vote. It never initiates migration.
// A later release must verify its saved MAIN baseline before allowing a move.
const SiteMigrationEnabled = false
const SiteMigrationDeferred = "Совместное использование TCP 443 доступно на втором этапе обновления. Туннель не изменён."

// SiteMigrationAvailable is only a UI hint; recheck the complete tuple under lock.
func SiteMigrationAvailable(n store.Node) bool {
	return SiteMigrationEnabled && n.Enabled && n.Health != "provisioning" && n.Port == 443 && realityNetwork(n.Tunnel) != "" && camoDomainOK(n.Host) && n.SSHPort > 0 && n.SSHPort != 80 && n.SSHPort != 443 && n.SSHPort != 8443 && !(camoTarget{host: n.Host, port: n.Port, transport: n.Tunnel, config: n.TunnelCfg}).sharedSite()
}

func siteProbeOutbound(raw []byte, id string, p tunnel.Params, ip netip.Addr) (map[string]any, error) {
	// The working master is never rewritten. Verify that we can actually use its
	// credentials against this exact node, not a second address from DNS.
	invalid := errors.New("исходящий туннель мастера не совпадает с настройками ноды")
	var root struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if json.Unmarshal(raw, &root) != nil || !ip.IsGlobalUnicast() {
		return nil, invalid
	}
	var ob map[string]any
	for _, v := range root.Outbounds {
		if v["tag"] == id {
			if ob != nil {
				return nil, invalid
			}
			ob = v
		}
	}
	expected, err := p.MasterOutbound(id)
	if err != nil {
		return nil, invalid
	}
	b, _ := json.Marshal(expected)
	var want map[string]any
	if json.Unmarshal(b, &want) != nil || ob == nil || ob["protocol"] != "vless" || !reflect.DeepEqual(ob["settings"], want["settings"]) {
		return nil, invalid
	}
	st, _ := ob["streamSettings"].(map[string]any)
	w, _ := want["streamSettings"].(map[string]any)
	for _, k := range []string{"network", "security", "realitySettings", "xhttpSettings"} {
		if !reflect.DeepEqual(st[k], w[k]) {
			return nil, invalid
		}
	}
	ob["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["address"] = ip.String()
	if !validPathOutbound(ob) {
		return nil, invalid
	}
	return ob, nil
}

// Refuse a stale node identity even when a host key is shared by cloned VPSes.
func (n camoTarget) matchesReality(raw []byte, local bool) bool {
	var cfg struct{ UUID, ShortID, PrivateKey, Path string }
	var root struct {
		Inbounds []struct {
			Tag, Protocol string
			Port          int
			Settings      struct{ Clients []struct{ ID string } }
			Stream        struct {
				Network, Security string
				Reality           struct {
					Dest, PrivateKey      string
					ShortIDs, ServerNames []string
				} `json:"realitySettings"`
				XHTTP struct{ Path string } `json:"xhttpSettings"`
			} `json:"streamSettings"`
		}
	}
	if json.Unmarshal([]byte(n.config), &cfg) != nil || json.Unmarshal(raw, &root) != nil || len(root.Inbounds) != 1 || cfg.UUID == "" || cfg.ShortID == "" {
		return false
	}
	ib := root.Inbounds[0]
	r := ib.Stream.Reality
	if ib.Tag != "vless-tunnel" || ib.Port != 443 || ib.Protocol != "vless" || len(ib.Settings.Clients) != 1 || ib.Settings.Clients[0].ID != cfg.UUID || ib.Stream.Network != realityNetwork(n.transport) || ib.Stream.Security != "reality" || r.PrivateKey == "" || cfg.PrivateKey != "" && cfg.PrivateKey != r.PrivateKey || len(r.ShortIDs) != 1 || r.ShortIDs[0] != cfg.ShortID {
		return false
	}
	if ib.Stream.Network == "xhttp" {
		if cfg.Path == "" {
			cfg.Path = "/tunnel"
		}
		if ib.Stream.XHTTP.Path != cfg.Path {
			return false
		}
	}
	if local {
		return r.Dest == "127.0.0.1:8443" && reflect.DeepEqual(r.ServerNames, []string{"cloudflare-dns.com", strings.ToLower(n.host)})
	}
	return r.Dest == "1.1.1.1:443" && reflect.DeepEqual(r.ServerNames, []string{"cloudflare-dns.com"})
}

type siteMigrationOps struct {
	ip     netip.Addr
	read   func(context.Context, sitePending) ([]byte, error)
	probe  func(context.Context) error
	start  func(context.Context, string, string, string) *exec.Cmd
	verify func(context.Context, string) error
}

func (a *API) runSiteMigration(ctx context.Context, n camoTarget, previous string, pending sitePending, data []byte, ops siteMigrationOps) error {
	var tc map[string]any
	if json.Unmarshal([]byte(n.config), &tc) != nil || tc == nil || tc["siteName"] != nil {
		return errors.New("неизвестное состояние сайта")
	}
	tc["siteName"], tc["legacySNI"] = strings.ToLower(n.host), true
	next, err := json.Marshal(tc)
	if err != nil {
		return err
	}
	identity := n.siteIdentity(previous, ops.ip)
	if pending.ID != "" {
		if pending.Node != identity {
			return errSitePending
		}
		return a.reconcileSite(ctx, n, previous, string(next), pending, ops)
	}
	old, err := ops.read(ctx, sitePending{})
	if err != nil || !n.matchesReality(old, false) {
		return errors.New("не подтверждены действующая конфигурация REALITY и идентификатор ноды")
	}
	if err = ops.probe(ctx); err != nil {
		return fmt.Errorf("переход отменён до изменений: %w", err)
	}
	pending = sitePending{ID: rand.Text(), Node: identity, Old: siteHash(old)}
	if err = a.changeSitePending(ctx, n, previous, sitePending{}, pending, "", nil); err != nil {
		return err
	}
	cmd := ops.start(ctx, realityNetwork(n.transport), pending.Old, pending.ID)
	err = camoConfirmWithin(ctx, cmd, data, 85*time.Second, func(c context.Context, digest string) error {
		if e := ops.verify(c, digest); e != nil {
			return e
		}
		if e := ops.probe(c); e != nil {
			return e
		}
		raw, e := ops.read(c, sitePending{})
		if e != nil || !n.matchesReality(raw, true) {
			return errors.New("нода не подтвердила новый адрес сайта")
		}
		vote := pending
		vote.Candidate, vote.Page = siteHash(raw), digest
		if e := a.changeSitePending(c, n, previous, pending, vote, "", nil); e != nil {
			return e
		}
		pending = vote
		return nil
	})
	check, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	actual, e := ops.read(check, pending)
	if e != nil {
		return errors.Join(err, errSitePending)
	}
	if err != nil {
		// A missing reply is never success, even with the candidate on disk.
		if siteHash(actual) == pending.Old && ops.probe(check) == nil {
			return errors.Join(err, a.changeSitePending(check, n, previous, pending, sitePending{}, "", nil))
		}
		return errors.Join(err, errSitePending)
	}
	if siteHash(actual) != pending.Candidate {
		return errSitePending
	}
	return a.changeSitePending(check, n, previous, pending, sitePending{}, string(next), actual)
}

// MigrateNodeSite is never called by routine Doctor, bulk sync or startup.
func (a *API) MigrateNodeSite(id string) error {
	if !SiteMigrationEnabled {
		return errors.New(SiteMigrationDeferred)
	}
	unlock, err := lockMaintenance(id)
	if err != nil {
		return err
	}
	defer unlock()
	if err = a.CheckTransportChange(id); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 330*time.Second)
	defer cancel()
	n, err := a.camoNode(ctx, id)
	if err != nil {
		return err
	}
	if n.port != 443 || realityNetwork(n.transport) == "" || !camoDomainOK(n.host) || n.ssh == 443 || n.ssh == 80 || n.ssh == 8443 || n.sharedSite() {
		return errors.New("не подходит для совместного HTTPS")
	}
	previous, pending, err := a.siteIntent(ctx, n.id)
	if err != nil {
		return err
	}
	ip, err := n.pinSite(ctx, previous, pending, net.DefaultResolver.LookupNetIP)
	if err != nil {
		return err
	}
	domain := strings.ToLower(n.host)
	var fields struct{ UUID, PublicKey, ShortID, Path string }
	if json.Unmarshal([]byte(n.config), &fields) != nil || fields.PublicKey == "" {
		return errors.New("неполная запись туннеля ноды")
	}
	tr := tunnel.TCPReality
	if realityNetwork(n.transport) == "xhttp" {
		tr = tunnel.XHTTPReality
	}
	p := tunnel.Params{Host: n.host, Port: n.port, Transport: tr, UUID: fields.UUID, PublicKey: fields.PublicKey, ShortID: fields.ShortID, Path: fields.Path}
	var data []byte
	if pending.ID == "" {
		data, err = a.camoArchive(ctx, domain, n.name)
		if err != nil {
			data = nil // Repair may reuse existing validated files.
		}
	}
	return a.runSiteMigration(ctx, n, previous, pending, data, siteMigrationOps{
		ip: ip,
		read: func(c context.Context, pending sitePending) ([]byte, error) {
			if pending.ID != "" {
				return n.command(c, ip, "python3 -I -c "+ShellQuote(siteOutcomeProgram())+" "+ShellQuote(domain)+" "+realityNetwork(n.transport)+" "+ShellQuote(pending.Old)+" "+ShellQuote(pending.ID)).Output()
			}
			return n.command(c, ip, "cat /usr/local/etc/xray/config.json").Output()
		},
		probe: func(c context.Context) error {
			raw, e := a.masterSnapshot()
			if e != nil {
				return errors.New("конфигурация мастера недоступна")
			}
			ob, e := siteProbeOutbound(raw, n.id, p, ip)
			if e != nil {
				return e
			}
			if _, e = CheckPathOutbound(c, ob); e != nil {
				return errors.New("не подтверждён обмен данными в туннеле мастера")
			}
			return nil
		},
		start: func(c context.Context, network, digest, operation string) *exec.Cmd {
			script := siteMigrationProgram(network, digest, operation)
			return n.command(c, ip, "python3 -I -c "+ShellQuote(script)+" "+ShellQuote(domain)+" repair-confirm local-tls")
		},
		verify: func(c context.Context, digest string) error {
			return verifyCamoHTTPS(c, domain, net.JoinHostPort(ip.String(), "443"), digest, nil)
		},
	})
}
