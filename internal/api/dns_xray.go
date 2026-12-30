package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/restore"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xray"
)

var errXrayDNSBusy = errors.New("не подтверждены штатный Xray и доступ или уже идёт обслуживание")

// Only the installer topology plus persisted panel outbounds and rules. A
// familiar DNS block alone is not authority to restart an arbitrary service.
func ownedXrayDNS(raw []byte, anchor store.Inbound, nodes []store.Node, allowed map[string]string, proof ...dnsMasterProof) bool {
	var cfg, stream map[string]any
	if len(raw) > 1<<20 || json.Unmarshal(raw, &cfg) != nil || len(cfg) != 8 || cfg["dns"] == nil || !anchor.Enabled || anchor.Tag != realityAnchorTag || anchor.Port != 443 || anchor.Protocol != "vless" || json.Unmarshal([]byte(anchor.Stream), &stream) != nil || stream["security"] != "reality" || stream["network"] != "tcp" {
		return false
	}
	same := func(v any, template string) bool {
		var want any
		return json.Unmarshal([]byte(template), &want) == nil && reflect.DeepEqual(v, want)
	}
	if !same(cfg["api"], `{"tag":"api","listen":"127.0.0.1:62789","services":["HandlerService","RoutingService","StatsService","ReflectionService"]}`) ||
		!same(cfg["policy"], `{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true},"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true,"statsUserOnline":true}}}`) ||
		!same(cfg["stats"], `{}`) || !same(cfg["log"], `{"loglevel":"warning"}`) {
		return false
	}
	ins, _ := cfg["inbounds"].([]any)
	if len(ins) != 2 || !same(ins[1], `{"tag":"api-in","listen":"127.0.0.1","port":62789,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}`) {
		return false
	}
	ib, _ := ins[0].(map[string]any)
	settings, _ := ib["settings"].(map[string]any)
	accounts, clients := settings["clients"].([]any)
	sniffing, _ := json.Marshal(masterSniffing())
	if len(ib) != 7 || ib["tag"] != anchor.Tag || ib["protocol"] != "vless" || ib["port"] != float64(443) || ib["listen"] != "0.0.0.0" || !same(ib["sniffing"], string(sniffing)) || !reflect.DeepEqual(ib["streamSettings"], stream) || len(settings) != 2 || settings["decryption"] != "none" || !clients {
		return false
	}
	// A restart must not resurrect a revoked account from the disk snapshot.
	seen := make(map[string]bool)
	for _, item := range accounts {
		cl, _ := item.(map[string]any)
		email, _ := cl["email"].(string)
		if len(cl) != 3 || email == "" || seen[email] || allowed[email] == "" || allowed[email] != cl["id"] || cl["flow"] != "xtls-rprx-vision" {
			return false
		}
		seen[email] = true
	}
	out, _ := cfg["outbounds"].([]any)
	if len(out) < 3 || !reflect.DeepEqual(out[0], nodesapi.FreedomIPv4("direct")) || !same(out[1], `{"tag":"blackhole","protocol":"blackhole"}`) || (!reflect.DeepEqual(out[2], nodesapi.FreedomIPv4("api")) && !same(out[2], `{"tag":"api","protocol":"freedom"}`)) {
		return false
	}
	tags := map[string]bool{"direct": true, "blackhole": true, "api": true}
	for _, item := range out[3:] {
		ob, _ := item.(map[string]any)
		id, _ := ob["tag"].(string)
		idx := slices.IndexFunc(nodes, func(n store.Node) bool { return n.ID == id })
		flat := tunnel.FlatOutbound(ob)
		if idx < 0 || id == "" || tags[id] || flat == nil {
			return false
		}
		if ob["protocol"] == "socks" {
			settings, _ := flat["settings"].(map[string]any)
			if len(ob) != 3 || !nodes[idx].Enabled || len(proof) != 1 || settings["port"] != float64(proof[0].socks[id]) {
				return false
			}
		} else if !matchesTransport(ob, nodes[idx]) {
			return false
		}
		tags[id] = true
	}
	route, _ := cfg["routing"].(map[string]any)
	rules, _ := route["rules"].([]any)
	if len(route) != 2 || len(rules) < 2 || route["domainStrategy"] != "AsIs" && route["domainStrategy"] != "IPIfNonMatch" || !same(rules[len(rules)-1], `{"type":"field","port":"0-65535","outboundTag":"direct"}`) {
		return false
	}
	api := false
	for _, item := range rules[:len(rules)-1] {
		if !api && same(item, `{"type":"field","inboundTag":["api-in"],"outboundTag":"api"}`) {
			api = true
			continue
		}
		rule, _ := item.(map[string]any)
		tag, _ := rule["ruleTag"].(string)
		dst, _ := rule["outboundTag"].(string)
		// Only the exact regenerated policy can authorize scoped fields,
		// including the verified source address on direct domain rules.
		managed := len(proof) == 1 && proof[0].routing && strings.HasPrefix(tag, xray.ManagedAWGRulePrefix) && reflect.DeepEqual(rule["inboundTag"], []any{xray.ManagedAWGInboundTag})
		if !tags[dst] || rule["type"] != "field" || !managed && !dnsManagedRule(tag, dst, rule) {
			return false
		}
	}
	return api
}

func dnsManagedRule(tag, dst string, rule map[string]any) bool {
	for k := range rule {
		switch k {
		case "type", "ruleTag", "outboundTag", "user", "ip", "domain", "protocol", "port":
		default:
			return false
		}
	}
	switch dst {
	case "direct":
		return len(rule) == 4 && (tag == "ru-ip" || tag == "ru-domain" || tag == "af-private" || tag == "always-direct-ip" || tag == "always-direct-domain") && (rule["ip"] != nil || rule["domain"] != nil)
	case "blackhole":
		return strings.HasPrefix(tag, "always-block-") || strings.HasPrefix(tag, "node-deny-") || strings.HasPrefix(tag, "budget-deny-") || strings.HasPrefix(tag, "ads:v1:")
	case "api":
		return false
	default:
		users, _ := rule["user"].([]any)
		return len(users) == 1 && rule["port"] == nil && slices.ContainsFunc([]string{"c:", "afpd:", "afpi:", "apd:", "api:"}, func(prefix string) bool { return strings.HasPrefix(tag, prefix) })
	}
}

// Refuse a stale disk handler even when the running core still serves users.
func (s *Server) dnsDiskReady(ctx context.Context, raw []byte, anchor store.Inbound, nodes []store.Node) bool {
	return s.dnsMasterFileReady(ctx, raw, anchor, nodes, nil)
}

func (s *Server) dnsMasterFileReady(ctx context.Context, raw []byte, anchor store.Inbound, nodes []store.Node, frozen *dnsCommit) bool {
	if len(raw) > 1<<20 {
		return false
	}
	// Only the two complete images pinned before begin may outlive their
	// routing policy. The worker independently verifies the exchange and PID.
	if frozen != nil {
		if !frozen.ownsMaster(raw) {
			return false
		}
	} else if !s.ctrl.DNSRoutingMatches(ctx, raw) {
		return false
	}
	access := map[string]map[string]string{anchor.Tag: {}}
	ports, ok := s.dnsMasterSOCKS(ctx)
	if !ok || !s.fleetReadAccess(ctx, access) {
		return false
	}
	if !ownedXrayDNS(raw, anchor, nodes, access[anchor.Tag], dnsMasterProof{socks: ports, routing: true}) {
		return false
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
		Routing   struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return false
	}
	for _, item := range cfg.Outbounds[3:] {
		tag, _ := item["tag"].(string)
		if item["protocol"] == "socks" {
			if !s.dnsProveSOCKS(ctx, tag, ports[tag]) {
				return false
			}
			delete(ports, tag)
			continue
		}
		if ok, err := s.xray.CascadeMatches(ctx, tag, tunnel.FlatOutbound(item), false); err != nil || !ok {
			return false
		}
	}
	if len(ports) != 0 || !s.dnsManagedReady(ctx) {
		return false
	}
	live, err := s.xray.ListRules(ctx)
	if err != nil {
		return false
	}
	var i int
	for _, rule := range cfg.Routing.Rules {
		if rule["ruleTag"] == nil {
			continue
		}
		for i < len(live) && live[i].GetRuleTag() == "" {
			i++
		}
		if i >= len(live) || live[i].GetRuleTag() != rule["ruleTag"] || live[i].GetTag() != rule["outboundTag"] {
			return frozen != nil && s.ctrl.DNSLiveRoutingMatches(ctx)
		}
		i++
	}
	for ; i < len(live); i++ {
		if live[i].GetRuleTag() != "" {
			return frozen != nil && s.ctrl.DNSLiveRoutingMatches(ctx)
		}
	}
	return true
}

func (s *Server) dnsMasterAccess(ctx context.Context) bool {
	if !s.fleetMasterReady(ctx) || s.domain == "" {
		return false
	}
	// Verify the panel's REALITY fallback via the real loopback TLS listener;
	// never transmit the owner session or secret API prefix to a probe.
	check, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	dial := tls.Dialer{Config: &tls.Config{ServerName: s.domain, MinVersion: tls.VersionTLS12}}
	conn, err := dial.DialContext(check, "tcp", "127.0.0.1:443")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (s *Server) previewXrayDNS(ctx context.Context, id string, servers []string) ([]string, string, error) {
	return s.changeXrayDNS(ctx, id, servers, "", nil, nil)
}

// Only call after a fresh owner confirmation of this server and restart.
// commit records the vote only; publication follows a confirmed worker result.
func (s *Server) applyXrayDNS(ctx context.Context, id string, servers []string, stamp string, commit func() error, journal ...*dnsCommit) error {
	if stamp == "" || commit == nil || len(journal) > 1 {
		return errXrayDNSBusy
	}
	var tx *dnsCommit
	if len(journal) == 1 {
		tx = journal[0]
	}
	_, _, err := s.changeXrayDNS(ctx, id, servers, stamp, commit, tx)
	return err
}

func (s *Server) changeXrayDNS(parent context.Context, id string, servers []string, stamp string, commit func() error, tx *dnsCommit) ([]string, string, error) {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	if ctx.Err() != nil || s.store == nil || s.xray == nil || s.ctrl == nil || s.doctorBusy.Load() || !s.fleet.gate.TryLock() {
		return nil, "", errXrayDNSBusy
	}
	defer s.fleet.gate.Unlock()
	recovery := tx != nil && commit == nil
	if pending, err := s.store.PendingExitDNS(id); err != nil || pending != recovery {
		return nil, "", nodesapi.ErrDNSUnconfirmed
	}
	if commit != nil || recovery {
		release, err := panelupdate.AcquireFleetJob(restoreDBPath())
		if err != nil {
			return nil, "", errXrayDNSBusy
		}
		defer release()
	} else if restore.RestoreLockHeld(restoreDBPath()) {
		return nil, "", errXrayDNSBusy
	}
	a := s.nodesAPI()
	nodes, err := s.store.AllNodesFullContext(ctx)
	if err != nil {
		return nil, "", errXrayDNSBusy
	}
	// A master restart also invalidates a concurrent transport switch's proof.
	for _, n := range nodes {
		if id != "" && n.ID != id {
			continue
		}
		release := s.reserveSurvey(n.ID)
		if release == nil {
			return nil, "", errXrayDNSBusy
		}
		defer release()
		unlock, e := a.LockNodeChange(n.ID)
		if e != nil {
			return nil, "", errXrayDNSBusy
		}
		defer unlock()
		pref, e := s.preference(n.ID)
		if e != nil || pref.Mode != "legacy" || surveyRunning(n.ID) || n.Health == "provisioning" {
			return nil, "", errXrayDNSBusy
		}
	}
	if !s.pathGuard.TryLock() {
		return nil, "", errXrayDNSBusy
	}
	defer s.pathGuard.Unlock()
	var target nodesapi.XrayDNSTarget
	var prove func() bool
	var masterRaw []byte
	var gate bool
	defer func() {
		if gate {
			s.inboundRepair.Unlock()
		}
	}()
	if id != "" {
		if !slices.ContainsFunc(nodes, func(n store.Node) bool { return n.ID == id && n.Enabled }) {
			return nil, "", errXrayDNSBusy
		}
		target, err = a.NodeXrayDNS(ctx, id, s.xray, false)
		if err != nil {
			return nil, "", errXrayDNSBusy
		}
		prove = func() bool {
			actual, e := a.NodeXrayDNS(ctx, id, s.xray, true)
			return e == nil && actual == target
		}
	} else {
		gate = s.inboundRepair.TryLock()
		if !gate {
			return nil, "", errXrayDNSBusy
		}
		anchor, e := s.store.GetInbound(realityAnchorTag)
		raw, readErr := a.MasterSnapshot()
		var frozen *dnsCommit
		if recovery {
			frozen = tx
		}
		if e != nil || anchor == nil || readErr != nil || !s.dnsMasterFileReady(ctx, raw, *anchor, nodes, frozen) || !recovery && !s.dnsMasterAccess(ctx) {
			return nil, "", errXrayDNSBusy
		}
		target = nodesapi.MasterXrayDNS(raw, restoreDBPath()+".restore.lock")
		masterRaw = raw
		if commit != nil {
			// A routing save can update SQLite during the worker's final DNS
			// check. A fenced disk file alone cannot authorize the vote.
			vote := commit
			commit = func() error {
				if !s.ctrl.DNSRoutingMatches(ctx, raw) {
					return errXrayDNSBusy
				}
				return vote()
			}
		}
		prove = func() bool {
			current := raw
			if recovery {
				// The worker may have exchanged B back to A and restarted it.
				snapshot, err := a.MasterSnapshot()
				if err != nil || !tx.ownsMaster(snapshot) {
					return false
				}
				current = snapshot
			}
			if s.xray.Reconnect() != nil {
				return false
			}
			if !recovery || !s.fleetAccessReady(ctx) || !s.dnsManagedReady(ctx) {
				// HY2 synchronization takes inboundRepair.RLock itself.
				s.inboundRepair.Unlock()
				gate = false
				s.RestoreInbounds()
				s.reconcileManagedAWG(ctx)
				gate = s.inboundRepair.TryLock()
				if !gate {
					return false
				}
			}
			// Restore current denies hot without replacing either worker image.
			if recovery && !s.ctrl.DNSRoutingMatches(ctx, current) && s.ctrl.RestoreRulesChecked(ctx) != nil {
				return false
			}
			return s.dnsMasterAccess(ctx) && s.dnsMasterFileReady(ctx, current, *anchor, nodes, frozen)
		}
	}
	var previous []string
	var revision string
	if recovery {
		err = tx.reconcile(ctx, a, target, servers, prove)
	} else {
		var prepare func(store.ExitDNSProof, string) error
		if tx != nil {
			prepare = tx.prepare
			if id == "" {
				prepare = func(proof store.ExitDNSProof, good string) error {
					// Close the last read/modify/write race before the durable
					// fence takes over, without holding the mutex across prove.
					if !balancer.LockProbeConfig(ctx) {
						return errXrayDNSBusy
					}
					defer balancer.UnlockMasterConfig()
					current, err := os.ReadFile(masterConfigPath)
					if err != nil || !bytes.Equal(current, masterRaw) || !s.ctrl.DNSRoutingMatches(ctx, masterRaw) {
						return errXrayDNSBusy
					}
					return tx.prepare(proof, good)
				}
			}
		}
		previous, revision, err = target.Run(ctx, a, slices.Clone(servers), stamp, prove, commit, prepare)
	}
	if commit != nil || recovery {
		if !recovery && id == "" && errors.Is(err, nodesapi.ErrDNSReverted) {
			if gate {
				s.inboundRepair.Unlock()
				gate = false
			}
			s.reconcileXray()
			cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			s.reconcileManagedAWG(cleanup)
			if !s.dnsMasterAccess(cleanup) || !s.dnsManagedReady(cleanup) || !s.dnsCascadesReady(cleanup) {
				err = nodesapi.ErrDNSUnconfirmed
			}
		}
		if tx != nil && !recovery {
			err = tx.finishApply(ctx, err)
		}
		// A routing save can land after the vote while the pending decision
		// still blocks publication. Recheck after releasing it, even on success.
		if id == "" && (err == nil || errors.Is(err, nodesapi.ErrDNSReverted)) && !s.ctrl.DNSRoutingMatches(ctx, masterRaw) {
			syncErr := s.ctrl.SyncRulesChecked(ctx)
			current, readErr := a.MasterSnapshot()
			anchor, e := s.store.GetInbound(realityAnchorTag)
			if syncErr != nil || readErr != nil || e != nil || anchor == nil || !s.dnsDiskReady(ctx, current, *anchor, nodes) || !s.dnsMasterAccess(ctx) {
				err = nodesapi.ErrDNSUnconfirmed
			}
		}
		level, msg := "ok", "DNS Xray применён"
		if err != nil {
			level, msg = "error", err.Error()
		}
		detail, _ := json.Marshal(map[string]string{"node": id})
		s.store.AddEvent("dns_xray", level, msg, string(detail))
	}
	return previous, revision, err
}
