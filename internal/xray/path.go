package xray

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
	"github.com/xtls/xray-core/app/proxyman"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/reality"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// All path operations run inside the caller's LockRules transaction. Never
// put a physical tag in a shared survey rule or a persistent config.
type pathHandler struct {
	node, tag string
	digest    [32]byte
}

const maxDrainingPaths = 32

// Xray keeps counters after handler eviction. Group by node independently of
// the current routing snapshot, including draining and unconfirmed paths.
func pathTagPrefix(node string) string {
	return fmt.Sprintf("xkit-path-%x-", sha256.Sum256([]byte(node)))
}

func (c *Client) NodeTrafficDelta(ctx context.Context, node string) (up, down int64) {
	for _, prefix := range []string{"outbound>>>" + node + ">>>traffic>>>", "outbound>>>" + pathTagPrefix(node)} {
		stats, err := c.QueryStats(ctx, prefix, true)
		if err != nil {
			continue
		}
		for _, st := range stats {
			name := st.GetName()
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			switch {
			case strings.HasSuffix(name, ">>>traffic>>>uplink"):
				up += st.GetValue()
			case strings.HasSuffix(name, ">>>traffic>>>downlink"):
				down += st.GetValue()
			}
		}
	}
	return up, down
}

func (c *Client) HasPath(node string) bool {
	_, ok := c.paths[node]
	return ok || c.pendingPath.node == node && node != ""
}

func (c *Client) outboundTags(ctx context.Context) (map[string]bool, error) {
	// An external restart can leave gRPC in transient failure even after the
	// listener has returned. Bound the wait while holding the routing lock.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := c.hd().ListOutbounds(ctx, &proxycmd.ListOutboundsRequest{}, grpc.WaitForReady(true))
	if err != nil {
		return nil, fmt.Errorf("list path handlers: %w", err)
	}
	tags := make(map[string]bool, len(resp.Outbounds))
	for _, h := range resp.Outbounds {
		tags[h.GetTag()] = true
	}
	return tags, nil
}

var (
	ErrRulesBusy      = errors.New("cascade rules busy")
	ErrCascadeChanged = errors.New("cascade routing changed")
)

// LockProbeRules limits contention on the control plane to a short slice of the existing deadline.
func (c *Client) LockProbeRules(ctx context.Context) bool { return util.LockProbe(ctx, &c.rulesMu) }

// CascadeMatches binds an isolated proof to the actual handler, not just a
// saved tag. Never hold the rule lock across RPC or expose the settings.
func (c *Client) CascadeMatches(ctx context.Context, node string, ob map[string]any, dynamic bool) (bool, error) {
	want, live, err := c.cascadeSnapshot(ctx, node, ob, dynamic)
	if err != nil {
		return false, err
	}
	for _, got := range live {
		if got.GetTag() == want.Tag {
			return matchesHandler(got, want), nil
		}
	}
	return false, nil
}

func matchesHandler(got, want *core.OutboundHandlerConfig) bool {
	return proto.Equal(got, want) || portableHandlerSettings(want.SenderSettings) == nil && proto.Equal(got, want)
}

func (c *Client) cascadeSnapshot(ctx context.Context, node string, ob map[string]any, dynamic bool) (*core.OutboundHandlerConfig, []*core.OutboundHandlerConfig, error) {
	if node == "" {
		return nil, nil, ErrCascadeChanged
	}
	if !c.LockProbeRules(ctx) {
		return nil, nil, ErrRulesBusy
	}
	path, active := c.paths[node]
	pending := c.pendingPath.node == node
	c.UnlockRules()
	if pending || dynamic != active {
		return nil, nil, ErrCascadeChanged
	}
	tag := node
	if active {
		tag = path.tag
	}
	data, err := json.Marshal(ob)
	var cfg conf.OutboundDetourConfig
	if err != nil || json.Unmarshal(data, &cfg) != nil {
		return nil, nil, errors.New("invalid cascade")
	}
	cfg.Tag = tag
	want, err := cfg.Build()
	if err != nil {
		return nil, nil, errors.New("invalid cascade settings")
	}
	handler := c.hd()
	if handler == nil {
		return nil, nil, errors.New("missing handler API")
	}
	live, err := handler.ListOutbounds(ctx, &proxycmd.ListOutboundsRequest{})
	if err != nil {
		return nil, nil, errors.New("cannot read running outbounds")
	}
	if !c.LockProbeRules(ctx) {
		return nil, nil, ErrRulesBusy
	}
	changed := path != c.paths[node] || c.pendingPath.node == node
	c.UnlockRules()
	if changed {
		return nil, nil, ErrCascadeChanged
	}
	return want, live.GetOutbounds(), nil
}

// CascadeRollbackCandidate distinguishes the restored file (false) from this
// operation's candidate (true) in one RPC. Anything else is inconclusive.
func (c *Client) CascadeRollbackCandidate(ctx context.Context, node string, file map[string]any, plan tunnel.Params, digest string) (bool, error) {
	old, handlers, err := c.cascadeSnapshot(ctx, node, file, false)
	if err != nil {
		return false, err
	}
	unknown := errors.New("unconfirmed cascade handler")
	var got *core.OutboundHandlerConfig
	for _, h := range handlers {
		if h.GetTag() == node {
			if got != nil {
				return false, unknown
			}
			got = h
		}
	}
	if got == nil {
		return false, unknown
	}
	if matchesHandler(got, old) {
		return false, nil
	}
	// Only the freshly generated fields are missing from the original node row.
	var sender proxyman.SenderConfig
	if proto.Unmarshal(got.GetSenderSettings().GetValue(), &sender) != nil {
		return false, unknown
	}
	stream := sender.GetStreamSettings()
	switch plan.Transport {
	case tunnel.TCPReality, tunnel.XHTTPReality:
		var r reality.Config
		security := stream.GetSecuritySettings()
		if len(security) != 1 || proto.Unmarshal(security[0].GetValue(), &r) != nil || len(r.ShortId) < 4 {
			return false, unknown
		}
		plan.PublicKey = base64.RawURLEncoding.EncodeToString(r.PublicKey)
		plan.ShortID = hex.EncodeToString(r.ShortId[:4]) // RandomHex(4), padded by Xray
	case tunnel.Hysteria2:
		var hy hysteria.Config
		var mask salamander.Config
		tr, udp := stream.GetTransportSettings(), stream.GetUdpmasks()
		if len(tr) != 1 || len(udp) != 1 || proto.Unmarshal(tr[0].GetSettings().GetValue(), &hy) != nil || proto.Unmarshal(udp[0].GetValue(), &mask) != nil {
			return false, unknown
		}
		plan.Hy2Pass, plan.Hy2Obfs = hy.Auth, mask.Password
	}
	ob, err := plan.MasterOutbound(node)
	data, e := json.Marshal(ob)
	var cfg conf.OutboundDetourConfig
	if err != nil || e != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != digest || json.Unmarshal(data, &cfg) != nil {
		return false, unknown
	}
	want, err := cfg.Build()
	if err != nil || !matchesHandler(got, want) {
		return false, unknown
	}
	return true, nil
}

// ExpectedPathRules is for drift detection, not publication.
func (c *Client) ExpectedPathRules(rules []*router.RoutingRule) []*router.RoutingRule {
	out, _ := c.pathRules(rules, nil)
	return out
}

func (c *Client) pathRules(rules []*router.RoutingRule, live map[string]bool) ([]*router.RoutingRule, error) {
	if len(c.paths) == 0 {
		return rules, nil
	}
	out := slices.Clone(rules)
	for i, r := range rules {
		h, ok := c.paths[r.GetTag()]
		if !ok {
			continue
		}
		if live != nil && !live[h.tag] {
			// The core may have restarted. Never send a stale temporary tag.
			if !live[h.node] {
				return nil, errors.New("path and original outbound unavailable")
			}
			continue
		}

		out[i] = proto.CloneOf(r)
		out[i].TargetTag = &router.RoutingRule_Tag{Tag: h.tag}
	}
	return out, nil
}

func (c *Client) removePath(ctx context.Context, tag string) error {
	rc, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, err := c.hd().RemoveOutbound(rc, &proxycmd.RemoveOutboundRequest{Tag: tag})
	return err
}

func (c *Client) reservePath(ctx context.Context) error {
	// A failed eviction must not turn repeated switches into unbounded growth.
	for len(c.draining) >= maxDrainingPaths {
		if err := c.removePath(ctx, c.draining[0].tag); err != nil {
			return fmt.Errorf("retire path: %w", err)
		}
		c.draining = c.draining[1:]
	}
	return nil
}

func (c *Client) preparePath(ctx context.Context, node string, outbound map[string]any, live map[string]bool) (pathHandler, bool, error) {
	var zero pathHandler
	old := c.paths[node]
	if outbound == nil {
		if old.tag != "" && live[old.tag] {
			return zero, false, c.reservePath(ctx)
		}
		return zero, false, nil
	}
	raw := maps.Clone(outbound)
	delete(raw, "tag")
	data, err := json.Marshal(raw)
	if err != nil {
		return zero, false, errors.New("invalid path JSON")
	}
	digest := sha256.Sum256(data)
	if old.digest == digest && live[old.tag] {
		return old, false, nil
	}
	for _, idle := range c.draining {
		if idle.node == node && idle.digest == digest {
			return idle, false, nil
		}
	}
	var ob conf.OutboundDetourConfig
	if json.Unmarshal(data, &ob) != nil {
		return zero, false, errors.New("invalid path outbound")
	}
	ob.Tag = pathTagPrefix(node) + rand.Text()
	cfg, err := ob.Build()
	if err != nil {
		return zero, false, errors.New("cannot build path outbound")
	}
	if err := portableHandlerSettings(cfg.SenderSettings); err != nil {
		return zero, false, errors.New("cannot encode path transport")
	}
	if err := c.reservePath(ctx); err != nil {
		return zero, false, err
	}
	if _, err = c.hd().AddOutbound(ctx, &proxycmd.AddOutboundRequest{Outbound: cfg}); err != nil {
		return zero, false, errors.Join(errors.New("add path outbound failed"), c.removePath(ctx, ob.Tag))
	}
	return pathHandler{node, ob.Tag, digest}, true, nil
}

// SwitchPath prepares a handler, publishes the routing snapshot, and only then
// retires the previous path. Reusing idle handlers preserves established streams.
func (c *Client) SwitchPath(ctx context.Context, node string, outbound map[string]any, snapshot *router.Config) error {
	live, err := c.outboundTags(ctx)
	if err != nil {
		return err
	}
	if node == "" || !live[node] {
		return errors.New("original outbound unavailable")
	}
	old := c.paths[node]
	c.draining = slices.DeleteFunc(c.draining, func(h pathHandler) bool { return !live[h.tag] })
	if pending := c.pendingPath; pending.node != "" {
		// Compensate an ambiguous previous switch before reusing or evicting any handler.
		if err := c.ReplaceRules(ctx, snapshot.Rule, snapshot.BalancingRule); err != nil {
			return err
		}
		if pending.tag != "" && live[pending.tag] && !slices.Contains(c.draining, pending) {
			c.draining = append(c.draining, pending)
		}
		c.pendingPath = pathHandler{}
	}
	next, added, err := c.preparePath(ctx, node, outbound, live)
	if err != nil {
		return err
	}
	if old == next {
		return nil
	}
	if added {
		live, err = c.outboundTags(ctx)
		if err != nil || !live[next.tag] {
			return errors.Join(errors.New("path outbound not confirmed"), err, c.removePath(ctx, next.tag))
		}
	}
	if c.paths == nil {
		c.paths = make(map[string]pathHandler)
	}
	if next.tag == "" {
		delete(c.paths, node)
	} else {
		c.paths[node] = next
	}
	rules, err := c.pathRules(snapshot.Rule, live)
	if err == nil {
		err = c.publishRules(ctx, rules, snapshot.BalancingRule)
	}
	if err != nil {
		if old.tag == "" {
			delete(c.paths, node)
		} else {
			c.paths[node] = old
		}
		rc, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rollback := c.ReplaceRules(rc, snapshot.Rule, snapshot.BalancingRule); rollback != nil {
			// A lost reply can mean the switch actually succeeded. Keep the handler.
			c.pendingPath = next
			c.pendingPath.node = node
			return errors.Join(err, fmt.Errorf("restore path routing: %w", rollback))
		}
		if added {
			return errors.Join(err, c.removePath(ctx, next.tag))
		}
		return err
	}
	c.draining = slices.DeleteFunc(c.draining, func(h pathHandler) bool { return h.tag == next.tag })
	if live[old.tag] && old.tag != "" {
		c.draining = append(c.draining, old)
	}

	return nil
}
