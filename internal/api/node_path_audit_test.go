package api

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func auditRoute(t *testing.T, mode, transport string) (*Server, *pathSlot, store.Node) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	n := store.Node{ID: "audit", Host: "192.0.2.1", Port: 443, Tunnel: transport}
	pref, _ := json.Marshal(pathPreference{Mode: mode, Active: "ipv4", Host: n.Host, Transport: n.Tunnel, Port: n.Port})
	if err = st.SetSetting(pathKey(n.ID), string(pref)); err != nil {
		t.Fatal(err)
	}
	slot := &pathSlot{active: "ipv4", endpoint: n.Host, checked: time.Now(), paths: nodesapi.NodePaths{IPv4: nodesapi.AddressPath{Node: n.Host, State: "ready"}, IPv6: nodesapi.AddressPath{Node: "2001:db8::1", State: "ready"}}}
	return &Server{store: st, pathOps: &pathOperations{}}, slot, n
}

func TestAuditSpareLeavesInstallTime(t *testing.T) {
	for _, mode := range []string{"auto", "optimal", "ipv4"} {
		t.Run(mode, func(t *testing.T) {
			s, slot, n := auditRoute(t, mode, "ws-tls")
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			s.pathOps.test = func(c context.Context, _ store.Node, ip string) (map[string]any, time.Duration, error) {
				if ip != n.Host {
					<-c.Done()
					return nil, 0, c.Err()
				}
				return map[string]any{"ip": ip}, time.Millisecond, nil
			}
			installed := false
			s.pathOps.install = func(c context.Context, _ string, ob map[string]any) error {
				installed = ob["ip"] == n.Host
				return c.Err()
			}
			if _, err := s.selectPath(ctx, slot, n, mode, false); err != nil || !installed {
				t.Fatalf("install=%t err=%v context=%v", installed, err, ctx.Err())
			}
		})
	}
}

func TestAuditGuardRecoveredPrimary(t *testing.T) {
	for _, mode := range []string{"auto", "optimal", "optimal-new-ip"} {
		t.Run(mode, func(t *testing.T) {
			changed := mode == "optimal-new-ip"
			if changed {
				mode = "optimal"
			}
			s, slot, n := auditRoute(t, mode, "awg")
			if changed {
				slot.paths.IPv4.Node = "192.0.2.99"
			}
			failures, guards := 0, 0
			peer := awgPathOps{
				guarded: func(_ context.Context, _, ip string) (time.Duration, error) {
					if ip != n.Host {
						guards++
						return 0, errAWGPrimaryHealthy
					}
					if !changed && failures < 2 {
						failures++
						return 0, errors.New("transient")
					}
					return time.Millisecond, nil
				},
				explicit: func(context.Context, string, string) (time.Duration, error) {
					t.Fatal("bypassed guard without isolated promotion")
					return 0, nil
				},
				spare: func(context.Context, nodesapi.AddressPath) (time.Duration, error) { return 0, errors.New("no spare") },
			}
			d, err := s.selectWithAWG(t.Context(), slot, n, mode, false, peer)
			if err != nil || guards != 1 || d != time.Millisecond || slot.active != "ipv4" || slot.endpoint != n.Host {
				t.Fatalf("err=%v guards=%d rtt=%s active=%s endpoint=%s", err, guards, d, slot.active, slot.endpoint)
			}
		})
	}
}
