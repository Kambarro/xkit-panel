package nodesapi

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"reflect"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
)

// Rebuild from local credentials only. The worker checked the canonical hash
// of every non-DNS field, so no configuration has to travel back over SSH.
func (t XrayDNSTarget) dnsGood(a *API, servers []string) (string, error) {
	n := t.node
	if n.id == "" {
		return "", nil
	}
	tp := a.paramsFromCfg(n.transport, n.host, n.port, n.config)
	tp.MTU = a.Store.NodeMTU(n.id)
	cfg, err := nodeConfig(tp, servers)
	if err != nil {
		return "", errDNSChanged
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	delete(cfg, "dns")
	if err != nil || switchHash(cfg) != t.expected {
		return "", errDNSChanged
	}
	return string(raw), nil
}

type DNSOutcome struct {
	Outcome  string `json:"outcome"`
	Revision string `json:"revision"`
}

// InspectDNS is read-only. In particular it must never launch a second vote.
func (t XrayDNSTarget) InspectDNS(ctx context.Context, a *API, d *store.ExitDNSDecision, servers []string) (DNSOutcome, string, error) {
	return t.inspectDNS(ctx, a, d, servers, false)
}

// ReconcileDNS is only for an owner-confirmed recovery. Never replay a vote.
func (t *XrayDNSTarget) ReconcileDNS(ctx context.Context, a *API, d *store.ExitDNSDecision, servers []string) (DNSOutcome, string, error) {
	if t.guard != "" {
		if !balancer.LockProbeConfig(ctx) {
			return DNSOutcome{}, "", ErrDNSUnconfirmed
		}
		defer balancer.UnlockMasterConfig()
	}
	if a == nil || a.Store == nil || ctx.Err() != nil {
		return DNSOutcome{}, "", ErrDNSUnconfirmed
	}
	current, err := a.Store.ReadExitDNSDecision(t.node.id)
	if err != nil || !reflect.DeepEqual(current, d) {
		return DNSOutcome{}, "", ErrDNSUnconfirmed
	}
	if fp, err := a.Store.ExitDNSFingerprint(t.node.id); err != nil || fp != d.Fingerprint {
		return DNSOutcome{}, "", ErrDNSUnconfirmed
	}
	out, good, err := t.inspectDNS(ctx, a, d, servers, true)
	if err == nil && out.Outcome == "restored" && t.guard != "" {
		// The second (read-only) pass must now pin A, not the pre-repair B.
		t.expected = d.Old
	}
	return out, good, err
}

func (t XrayDNSTarget) inspectDNS(ctx context.Context, a *API, d *store.ExitDNSDecision, servers []string, recoverPending bool) (DNSOutcome, string, error) {
	var zero DNSOutcome
	if d == nil || d.ID != t.node.id || t.identity == "" || d.Target != t.identity || d.Fingerprint != t.fingerprint || !siteOpID.MatchString(d.Op) || !siteDigest.MatchString(d.Old) || !siteDigest.MatchString(d.Candidate) {
		return zero, "", ErrDNSUnconfirmed
	}
	good, err := t.confirmedDNSGood(a, servers)
	if err != nil || siteHash([]byte(good)) != d.Good {
		return zero, "", ErrDNSUnconfirmed
	}
	request, _ := json.Marshal(map[string]any{"guard": t.guard, "op": "", "expected": t.expected, "servers": servers, "inspect": []string{d.Op, d.Old, d.Candidate}, "recover": recoverPending})
	cmd := t.command(ctx, "")
	cmd.Stdin = bytes.NewReader(append(request, '\n'))
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return zero, "", ErrDNSUnconfirmed
	}
	if n := t.node; n.id != "" {
		err = a.startEnabledTarget(ctx, n.id, n.host, n.ssh, cmd.Start)
	} else {
		err = cmd.Start()
	}
	if err != nil {
		return zero, "", ErrDNSUnconfirmed
	}
	raw, err := io.ReadAll(io.LimitReader(pipe, 1025))
	pipe.Close()
	var out DNSOutcome
	if cmd.Wait() != nil || err != nil || len(raw) > 1024 || jsonv2.Unmarshal(raw, &out, jsonv2.RejectUnknownMembers(true)) != nil || !siteDigest.MatchString(out.Revision) {
		return zero, "", ErrDNSUnconfirmed
	}
	if out.Outcome == "reverted" || out.Outcome == "committed" && d.Voted || out.Outcome == "restored" && recoverPending {
		return out, good, nil
	}
	return zero, "", ErrDNSUnconfirmed
}
