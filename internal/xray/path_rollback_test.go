package xray

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/kambarro/xkit-panel/internal/tunnel"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/grpc"
)

type rollbackHandlers struct {
	proxycmd.HandlerServiceClient
	list []*core.OutboundHandlerConfig
	err  error
}

func (h *rollbackHandlers) ListOutbounds(context.Context, *proxycmd.ListOutboundsRequest, ...grpc.CallOption) (*proxycmd.ListOutboundsResponse, error) {
	return &proxycmd.ListOutboundsResponse{Outbounds: h.list}, h.err
}

func TestCascadeRollbackCandidate(t *testing.T) {
	const node = "node-test"
	h := new(rollbackHandlers)
	c := &Client{Handler: h}
	base := tunnel.Params{Host: "node.example.com", SNI: "node.example.com", UUID: "11111111-2222-4333-8444-555555555555", Port: 8443, MTU: 1320, Transport: tunnel.WSTLS}
	old, _ := base.MasterOutbound(node)
	if match, err := new(Client).CascadeRollbackCandidate(t.Context(), node, old, base, ""); err == nil || match {
		t.Fatal("missing handler API accepted")
	}
	for _, tr := range []tunnel.Transport{tunnel.WSTLS, tunnel.GRPCTLS, tunnel.TCPReality, tunnel.XHTTPReality, tunnel.Hysteria2} {
		t.Run(string(tr), func(t *testing.T) {
			plan := base
			plan.Transport, plan.Port = tr, 8444
			full := plan
			full.PublicKey, full.ShortID = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", "01020300"
			full.Hy2Pass, full.Hy2Obfs = "fixture-pass", "fixture-mask"
			candidate, _ := full.MasterOutbound(node)
			data, _ := json.Marshal(candidate)
			digest := fmt.Sprintf("%x", sha256.Sum256(data))
			var cfg conf.OutboundDetourConfig
			if json.Unmarshal(data, &cfg) != nil {
				t.Fatal("bad fixture")
			}
			active, err := cfg.Build()
			if err != nil {
				t.Fatal("cannot build candidate")
			}
			check := func(file map[string]any, hash string, want, fail bool) {
				t.Helper()
				got, err := c.CascadeRollbackCandidate(t.Context(), node, file, plan, hash)
				if got != want || (err != nil) != fail {
					t.Fatalf("restart=%t, error=%t", got, err != nil)
				}
			}
			h.list = []*core.OutboundHandlerConfig{active}
			check(old, digest, true, false)
			check(candidate, digest, false, false)
			check(old, fmt.Sprintf("%x", sha256.Sum256(nil)), false, true)
			h.err = errors.New("RPC failed")
			check(old, digest, false, true)
			h.err = nil
			h.list = nil
			check(old, digest, false, true)
			h.list = []*core.OutboundHandlerConfig{active, active}
			check(old, digest, false, true)
			h.list = h.list[:1]
			c.pendingPath.node = node
			check(old, digest, false, true)
			c.pendingPath = pathHandler{}
			if portableHandlerSettings(active.SenderSettings) != nil {
				t.Fatal("invalid portable settings")
			}
			check(old, digest, true, false)
			active.ProxySettings = nil // same sender and tag but not the complete outbound
			check(old, digest, false, true)
		})
	}
}
