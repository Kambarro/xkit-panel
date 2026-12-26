package balancer

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/xray"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/grpc"
)

type probeHandlers struct {
	proxycmd.HandlerServiceClient
	live  *core.OutboundHandlerConfig
	calls atomic.Int32
}

func (h *probeHandlers) ListOutbounds(context.Context, *proxycmd.ListOutboundsRequest, ...grpc.CallOption) (*proxycmd.ListOutboundsResponse, error) {
	h.calls.Add(1)
	return &proxycmd.ListOutboundsResponse{Outbounds: []*core.OutboundHandlerConfig{h.live}}, nil
}

// Keep the real ticker cadence and CascadeMatches. Force reevaluation to
// win every tied tick; the 60 s maintenance job must still run on schedule.
func TestProbeCoincidentLoops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := conf.OutboundDetourConfig{Tag: "node", Protocol: "freedom"}
		ob, err := cfg.Build()
		if err != nil {
			t.Fatal(err)
		}
		h := &probeHandlers{live: ob}
		x := &xray.Client{Handler: h}
		c := &Controller{xray: x, bal: &Balancer{}, stopCh: make(chan struct{})}
		locked := make(chan struct{})
		var attempts, checks, maintenance atomic.Int32
		probe := func(ctx context.Context) {
			if attempts.Add(1)%2 == 0 {
				<-locked
			}
			child, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if match, e := x.CascadeMatches(child, "node", map[string]any{"protocol": "freedom"}, false); e == nil && match {
				checks.Add(1)
			}
		}
		reeval := func(context.Context) {
			x.LockRules()
			locked <- struct{}{}
			time.Sleep(40 * time.Millisecond)
			x.UnlockRules()
		}
		c.startLoops(t.Context(), [3]func(context.Context){probe, reeval, func(context.Context) { maintenance.Add(1) }})
		defer c.Stop()
		time.Sleep(91 * time.Second)
		synctest.Wait()
		if attempts.Load() != 6 || checks.Load() != 6 || h.calls.Load() != 6 || maintenance.Load() != 1 {
			t.Fatalf("attempts=%d verified=%d RPC=%d enforce=%d", attempts.Load(), checks.Load(), h.calls.Load(), maintenance.Load())
		}
	})
}
