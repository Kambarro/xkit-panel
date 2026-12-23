package xray

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/infra/conf"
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
