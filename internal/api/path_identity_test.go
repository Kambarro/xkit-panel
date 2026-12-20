package api

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/pathpolicy"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestPathModeChangeResetsPromotion(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n := store.Node{ID: "mode-change", Host: "192.0.2.1", Port: 443, Tunnel: "ws-tls"}
	paths := nodesapi.NodePaths{
		IPv4: nodesapi.AddressPath{Node: n.Host, Master: "192.0.2.2", State: "ready"},
		IPv6: nodesapi.AddressPath{Node: "2001:db8::1", Master: "2001:db8::2", State: "ready"},
	}
	s := &Server{store: st, pathOps: &pathOperations{
		discover: func(context.Context, string, string) nodesapi.NodePaths { return paths },
		test: func(context.Context, store.Node, string) (map[string]any, time.Duration, error) {
			return nil, time.Millisecond, nil
		},
		install: func(context.Context, string, map[string]any) error { return nil },
	}}
	slot := s.pathSlot(n.ID)
	if _, err := s.selectPath(t.Context(), slot, n, "auto", true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(10 * time.Minute)
	slot.policy.Promote(now, true)
	slot.policy.Promote(now.Add(time.Minute), true)
	// Keep the same active address and change only the policy.
	if _, err := s.selectPath(t.Context(), slot, n, "ipv6", true); err != nil {
		t.Fatal(err)
	}
	if slot.policy.Promote(now.Add(2*time.Minute), true) {
		t.Fatal("confirmations survived a mode change")
	}
}

func TestPathPromotionIdentity(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, change := range []string{"node", "master", "active", "unknown", "noMaster", "host", "port", "transport", "same"} {
		t.Run(change, func(t *testing.T) {
			n := store.Node{ID: "pair-" + change, Host: "192.0.2.1", Port: 443, Tunnel: "awg", Enabled: true}
			paths := nodesapi.NodePaths{IPv4: nodesapi.AddressPath{Node: n.Host, Master: "192.0.2.2", State: "ready"}, IPv6: nodesapi.AddressPath{Node: "2001:db8::1", Master: "2001:db8::2", State: "ready"}}
			s := &Server{store: st, pathOps: &pathOperations{discover: func(context.Context, string, string) nodesapi.NodePaths { return paths }}}
			slot := s.pathSlot(n.ID)
			slot.paths = paths
			s.history(n, slot)
			now := time.Now()
			checks := 0
			monitor := pathpolicy.Monitor{AWG: true, Check: func(f string) bool {
				if f == "ipv6" {
					checks++
				}
				return true
			}, Spare: func(string) bool { return true }}
			probe := func() string {
				now = now.Add(time.Minute)
				return slot.policy.Select(now, "auto", "ipv4", monitor)
			}
			for range 2 {
				if probe() != "ipv4" {
					t.Fatal("premature promotion")
				}
			}
			switch change {
			case "node":
				paths.IPv6.Node = "2001:db8::9"
			case "master":
				paths.IPv6.Master = "2001:db8::9"
			case "active":
				paths.IPv4.Master = "192.0.2.9"
			case "unknown":
				paths.IPv6 = nodesapi.AddressPath{State: "unknown"}
			case "noMaster":
				paths.IPv6.Master = ""
			case "host":
				n.Host = "192.0.2.9"
			case "port":
				n.Port++
			case "transport":
				n.Tunnel = "ws-tls"
			}
			if err := st.UpsertNode(n); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.nodePath(w, httptest.NewRequest("GET", "/?id="+n.ID, nil))
			if w.Code != 200 {
				t.Fatal(w.Body.String())
			}
			if change == "same" {
				if probe() != "ipv6" {
					t.Fatal("stable streak lost")
				}
				return
			}
			if change == "unknown" || change == "noMaster" {
				slot.paths.IPv6 = nodesapi.AddressPath{Node: "2001:db8::1", Master: "2001:db8::2", State: "ready"}
			}
			s.history(n, slot)
			if probe() != "ipv4" || checks != 0 {
				t.Fatal("old confirmations promoted new pair")
			}
			if probe() != "ipv4" || probe() != "ipv6" || checks != 1 {
				t.Fatal("expected promotion after three new confirmations")
			}
		})
	}
}
