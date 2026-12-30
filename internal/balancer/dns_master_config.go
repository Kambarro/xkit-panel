package balancer

import (
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"github.com/kambarro/xkit-panel/internal/store"
)

var errMasterDNSPending = errors.New("конфигурация мастера защищена до завершения сверки DNS Xray")

type frozenRouting struct{ config []byte }

func (*frozenRouting) Error() string { return errMasterDNSPending.Error() }

// Caller holds masterConfigMu. The worker's intent survives a crash; the
// SQLite decision also covers a lost reply after the worker removed its intent.
func MasterConfigFence(path string, st *store.Store) error {
	if _, err := os.Lstat(filepath.Join(filepath.Dir(path), ".xkit-dns-intent")); !os.IsNotExist(err) {
		return errMasterDNSPending
	}
	if st != nil {
		if pending, err := st.PendingExitDNS(""); err != nil || pending {
			return errMasterDNSPending
		}
	}
	return nil
}

func sameRouting(a, b []byte) bool {
	var x, y struct {
		Routing map[string]any `json:"routing"`
	}
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && x.Routing != nil && reflect.DeepEqual(x.Routing, y.Routing)
}

const dnsInstallerRouting = `{"routing":{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","inboundTag":["api-in"],"outboundTag":"api"},{"type":"field","port":"0-65535","outboundTag":"direct"}]}}`

// DNSRoutingMatches compares conditions and order, not just the tag pairs
// returned by ListRule. The vote already owns masterConfigMu, so never wait
// indefinitely for a publisher holding rulesMu in the opposite order.
func (c *Controller) DNSRoutingMatches(ctx context.Context, data []byte) bool {
	return c.dnsRoutingMatches(ctx, data, false)
}

// A retry can find the current policy already hot while DNS still owns the
// old file. This check is not authorization for the file or a new vote.
func (c *Controller) DNSLiveRoutingMatches(ctx context.Context) bool {
	return c.dnsRoutingMatches(ctx, nil, true)
}

func (c *Controller) dnsRoutingMatches(ctx context.Context, data []byte, live bool) bool {
	if c == nil || c.xray == nil || !c.xray.LockProbeRules(ctx) {
		return false
	}
	defer c.xray.UnlockRules()
	in, err := c.bal.routingInputs(ctx)
	if err != nil {
		return false
	}
	_, users, err := in.userRules(nil)
	if err != nil {
		return false
	}
	// Start from the installer, not the input: the normal renderer preserves
	// foreign rules and may load their geodata.
	base := []byte(dnsInstallerRouting)
	out, err := renderRoutingConfig(base, in.mode, in.hasNodes, in.datFile, in.always, users)
	if err != nil || ctx.Err() != nil {
		return false
	}
	if live {
		plan, err := parseRoutingSnapshot(out)
		return err == nil && confirmRouting(ctx, c.xray, plan.Rule, c.InboundTag) == nil
	}
	return sameRouting(data, out) || len(users) == 0 && len(directPolicy(in.mode, in.hasNodes, in.datFile, in.always, false)) == 0 && sameRouting(data, base)
}
