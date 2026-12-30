package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/netip"
	"regexp"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

var dnsPathName = regexp.MustCompile(`(?i)^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$`)
var errDNSPath = errors.New("Нет актуального подтверждения DNS и туннеля для адреса ноды. Обновите адреса и проверьте маршрут")

// One verified address per family, only for this process and this pathSlot.
// A restored database or quality history cannot resurrect a lease.
type dnsPathEntry struct {
	IP           string `json:"ip"`
	VerifiedAt   int64  `json:"verified_at"`
	ExpiresAt    int64  `json:"expires_at"`
	until, renew time.Time
}

func (e dnsPathEntry) valid(now time.Time) bool {
	return e.IP != "" && now.Before(e.until) && now.Unix() >= e.VerifiedAt && now.Unix() < e.ExpiresAt
}

type dnsPathCache struct {
	identity [32]byte
	mtu      int
	lease    *store.AssignmentLease
	entries  map[string]dnsPathEntry
	reason   string
}

// Match the registered credentials and exact single-hop config before
// contacting a numeric address. paramsFromCfg can fetch a key via SSH, so
// only reconstruct public outbound fields here; never edit the real config.
func dnsPathIdentity(raw []byte, n store.Node, mtu int, mode string) ([32]byte, bool) {
	var zero [32]byte
	var cfg struct {
		UUID      string `json:"uuid"`
		PublicKey string `json:"publicKey"`
		ShortID   string `json:"shortId"`
		SNI       string `json:"sni"`
		SiteName  string `json:"siteName"`
		LegacySNI bool   `json:"legacySNI"`
		Path      string `json:"path"`
		Password  string `json:"hy2Pass"`
		Obfs      string `json:"hy2Obfs"`
	}
	if !n.Enabled || !validPathMode(mode) || mode == "legacy" || len(n.Host) > 253 || !dnsPathName.MatchString(n.Host) || jsonv2.Unmarshal([]byte(n.TunnelCfg), &cfg) != nil {
		return zero, false
	}
	p := tunnel.Params{Host: n.Host, Port: n.Port, Transport: canonicalTransport(n.Tunnel), UUID: cfg.UUID, PublicKey: cfg.PublicKey, ShortID: cfg.ShortID, SNI: cfg.SNI, SiteName: cfg.SiteName, LegacySNI: cfg.LegacySNI, Path: cfg.Path, Hy2Pass: cfg.Password, Hy2Obfs: cfg.Obfs}
	switch p.Transport {
	case tunnel.TCPReality, tunnel.XHTTPReality:
		if p.UUID == "" || p.PublicKey == "" || p.ShortID == "" {
			return zero, false
		}
	case tunnel.WSTLS:
		if p.SNI == "" || p.UUID == "" {
			return zero, false
		}
	case tunnel.Hysteria2:
		if p.SNI == "" || p.Hy2Pass == "" {
			return zero, false
		}
	default:
		return zero, false
	}
	ob, err := tunnel.ReadMasterOutbound(raw, n.ID)
	if err != nil || !matchesTransport(ob, n) {
		return zero, false
	}
	expected, err := p.MasterOutbound(n.ID)
	if err != nil {
		return zero, false
	}
	// Preserve explicit pins, WS Host and existing MSS. Other deviations
	// (including nested dialers or insecure TLS) must not acquire trust.
	st := ob["streamSettings"].(map[string]any)
	want := expected["streamSettings"].(map[string]any)
	if sock, ok := st["sockopt"].(map[string]any); ok && len(sock) == 1 && sock["tcpMaxSeg"] != nil {
		want["sockopt"] = sock
	}
	if tls, ok := st["tlsSettings"].(map[string]any); ok && want["tlsSettings"] != nil {
		if pin, ok := tls["pinnedPeerCertSha256"].(string); ok && pin != "" {
			want["tlsSettings"].(map[string]any)["pinnedPeerCertSha256"] = pin
		}
	}
	if ws, ok := st["wsSettings"].(map[string]any); ok && p.Transport == tunnel.WSTLS {
		if host, ok := ws["host"].(string); ok && host != "" {
			want["wsSettings"].(map[string]any)["host"] = host
		}
	}
	a, _ := json.Marshal(ob)
	b, _ := json.Marshal(expected)
	if !bytes.Equal(a, b) {
		return zero, false
	}
	key, _ := json.Marshal([]any{mode, n.ID, n.Host, n.Port, n.SSHPort, n.Tunnel, n.TunnelCfg, mtu, ob})
	return sha256.Sum256(key), true
}

type dnsPathRun struct {
	s       *Server
	slot    *pathSlot
	node    store.Node
	pref    pathPreference
	mode    string
	mtu     int
	raw     []byte
	answers map[string]map[string]time.Time
	resolve func(context.Context, string, string) map[string]time.Time
}

func (s *Server) beginDNSPath(ctx context.Context, slot *pathSlot, n store.Node, pref pathPreference, mode string) (*dnsPathRun, error) {
	if s.cascadeChecks == nil || s.cascadeChecks.snapshot == nil || s.cascadeChecks.check == nil {
		return nil, errHealthUnknown
	}
	raw, err := s.cascadeChecks.snapshot(ctx)
	if err != nil {
		return nil, errors.Join(errHealthUnknown, err)
	}
	mtu := s.store.NodeMTU(n.ID)
	key, ok := dnsPathIdentity(raw, n, mtu, mode)
	if !ok || key != slot.dns.identity {
		slot.dns.lease.Revoke()
	}
	if !ok {
		slot.dns = dnsPathCache{}
		return nil, errors.Join(errHealthUnknown, errDNSPath)
	}
	if key != slot.dns.identity {
		slot.dns = dnsPathCache{identity: key, mtu: mtu, entries: make(map[string]dnsPathEntry)}
	}
	return &dnsPathRun{s: s, slot: slot, node: n, pref: pref, mode: mode, mtu: mtu, raw: raw, answers: make(map[string]map[string]time.Time), resolve: s.pathOperations().resolve}, nil
}

func (d *dnsPathRun) current(ctx context.Context) bool {
	n := d.s.pathNode(d.node.ID)
	pref, err := d.s.preference(d.node.ID)
	if err != nil || n == nil || d.pref != pref || ctx.Err() != nil {
		return false
	}
	raw, err := d.s.cascadeChecks.snapshot(ctx)
	if err != nil {
		return false
	}
	key, ok := dnsPathIdentity(raw, *n, d.s.store.NodeMTU(n.ID), d.mode)
	end, bounded := ctx.Deadline()
	return ok && key == d.slot.dns.identity && ctx.Err() == nil && (!bounded || time.Now().Before(end))
}

func (d *dnsPathRun) lookup(ctx context.Context, family string) map[string]time.Time {
	if answers, ok := d.answers[family]; ok {
		return answers
	}
	// Don't turn a slow resolver into an expired health probe. A timeout is
	// not proof of withdrawal; a definite replacement is.
	budget := 2 * time.Second
	if end, ok := ctx.Deadline(); ok {
		if remaining := time.Until(end) / 4; remaining < budget {
			budget = remaining
		}
	}
	c, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var answers map[string]time.Time
	if d.resolve != nil {
		answers = d.resolve(c, d.node.Host, family)
	}
	d.answers[family] = answers
	if answers != nil {
		prev := d.slot.dns.entries[family]
		if family == d.slot.active {
			until := answers[d.slot.endpoint]
			d.slot.dns.lease.Shorten(until.Add(-time.Duration(until.Nanosecond())))
		}
		if until := answers[prev.IP]; !time.Now().Before(until) {
			delete(d.slot.dns.entries, family)
		} else if until.Before(prev.until) {
			// A shorter TTL is binding even if the new handshake is inconclusive.
			prev.until, prev.ExpiresAt = until, until.Unix()
			prev.renew = time.Now()
			d.slot.dns.entries[family] = prev
		}
	}
	return answers
}

// GET can reorder inventory. Prefer the installed address, never its
// neighbour's TTL. Keep at most one fallback within the same probe budget.
func (d *dnsPathRun) candidates(ctx context.Context, family, inventory string) (first, spare string, withdrawn bool) {
	entry := d.slot.dns.entries[family]
	now := time.Now()
	active := family == d.slot.active && d.slot.endpoint != "" && (d.slot.installed != nil || entry.IP == d.slot.endpoint)
	first = inventory
	if active {
		first = d.slot.endpoint
	}
	if first == "" || first == entry.IP && entry.valid(now) && now.Before(entry.renew) {
		return first, "", false
	}
	answers := d.lookup(ctx, family)
	if answers == nil {
		return first, "", false
	}
	now = time.Now()
	if !now.Before(answers[first]) {
		if !active || !now.Before(answers[inventory]) {
			return "", "", active
		}
		first, withdrawn = inventory, true
	}
	for ip, until := range answers {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Is6() != (family == "ipv6") || ip == first || !now.Before(until) {
			continue
		}
		if ip == inventory {
			return first, ip, withdrawn
		}
		if spare == "" || ip < spare {
			spare = ip
		}
	}
	return first, spare, withdrawn
}

func (d *dnsPathRun) test(ctx context.Context, n store.Node, ip string) (map[string]any, time.Duration, error) {
	family := "ipv4"
	addr, e := netip.ParseAddr(ip)
	if e != nil || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return nil, 0, errors.Join(errHealthUnknown, errDNSPath)
	}
	if addr.Is6() {
		family = "ipv6"
	}
	cache := &d.slot.dns
	prior := cache.entries[family]
	now := time.Now()
	until := prior.until
	fresh := prior.IP != ip || !prior.valid(now) || !now.Before(prior.renew) || d.answers[family] != nil
	if fresh {
		answers := d.lookup(ctx, family)
		if answers != nil || prior.IP != ip || !prior.valid(now) {
			until = answers[ip]
		}
	}
	ob, err := pathOutbound(d.raw, n.ID, ip, d.mtu)
	if err != nil || !time.Now().Before(until) {
		cache.reason = errDNSPath.Error()
		return nil, 0, errors.Join(errHealthUnknown, errDNSPath)
	}
	// A new lease requires a new transport handshake, not a warm QUIC session.
	var rtt time.Duration
	if fresh || ip != d.slot.endpoint {
		rtt, err = probeTargets(ctx, 1-d.slot.nextTarget, func(c context.Context, a nodesapi.CascadeAttempt) (time.Duration, error) {
			return d.s.cascadeChecks.check(c, ob, n.Port, a, true)
		})
	} else {
		rtt, err = d.s.cascadeChecks.outbound(ctx, n, ob, 1-d.slot.nextTarget)
	}
	if err != nil {
		if prior.IP == ip && !errors.Is(err, errHealthUnknown) {
			if ip == d.slot.endpoint {
				cache.lease.Revoke()
			}
			delete(cache.entries, family)
		}
		cache.reason = "Не подтверждён обмен через туннель ноды"
		return nil, 0, err
	}
	now = time.Now()
	entry := dnsPathEntry{IP: ip, VerifiedAt: now.Unix(), ExpiresAt: until.Unix(), until: until, renew: prior.renew}
	if !entry.valid(now) || ctx.Err() != nil {
		cache.reason = errDNSPath.Error()
		return nil, 0, errors.Join(errHealthUnknown, errDNSPath)
	}
	if fresh && d.answers[family] != nil {
		entry.renew = until.Add(-until.Sub(now) / 4)
	}
	cache.entries[family] = entry
	cache.reason = ""
	if fresh && d.answers[family] == nil {
		cache.reason = "Не удалось обновить DNS. Действует только прежний срок подтверждения"
	}
	return ob, rtt, nil
}
