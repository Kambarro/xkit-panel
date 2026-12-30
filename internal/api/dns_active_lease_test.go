package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

func TestDNSPathLiveMatchCannotRebindLease(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.pathOps.resolve = func(context.Context, string, string) map[string]time.Time {
		return map[string]time.Time{slot.endpoint: time.Now().Add(time.Minute)}
	}
	s.pathOps.install = func(context.Context, string, map[string]any) error { return nil }
	s.cascadeChecks.matches = func(context.Context, string, map[string]any, bool) (bool, error) {
		s.store.SetDefaultNodeMTU(1370)
		return true, nil
	}
	if got := s.observeNodePath(ctx, n); got.Known || got.Skip != "dns_path_unverified" || !got.LeaseUntil.IsZero() {
		t.Fatalf("lease transferred to changed MTU: %+v", got)
	}
}

func TestDNSPathRefreshNeverLeasesDifferentActiveIP(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, b := slot.endpoint, "192.0.2.2"
	deadline := time.Now().Add(60 * time.Second)
	answers := map[string]time.Time{a: deadline}
	s.pathOps.resolve = func(context.Context, string, string) map[string]time.Time { return answers }
	s.pathOps.install = func(context.Context, string, map[string]any) error { return nil }
	s.cascadeChecks.matches = func(context.Context, string, map[string]any, bool) (bool, error) { return true, nil }
	obs := s.observeNodePath(ctx, n)
	paths, err := s.store.AssignmentPaths(ctx, n.ID)
	if err != nil || !obs.OK || !obs.Lease.Matches(paths[n.ID], time.Now()) {
		t.Fatal("missing active lease", err)
	}
	pref, err := s.preference(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func() {
		d, err := s.beginDNSPath(ctx, slot, n, pref, pref.Mode)
		if err != nil {
			t.Fatal(err)
		}
		d.refresh(ctx)
	}
	shorter := deadline.Add(-30 * time.Second)
	answers = map[string]time.Time{a: shorter, b: deadline}
	refresh()
	if !obs.Lease.Matches(paths[n.ID], time.Now()) || obs.Lease.Matches(paths[n.ID], shorter) {
		t.Error("shorter TTL not respected")
	}
	answers = map[string]time.Time{b: deadline}
	refresh()
	if slot.endpoint != a || slot.dns.entries[slot.active].IP != b || obs.Lease.Matches(paths[n.ID], time.Now()) {
		t.Fatal("B renewed admission on A")
	}
}

func TestDNSPathColdMultipleAnswers(t *testing.T) {
	for _, family := range []string{"ipv4", "ipv6"} {
		t.Run(family, func(t *testing.T) {
			s, slot, n := dnsPathFixture(t)
			a, b := slot.endpoint, "192.0.2.2"
			if family == "ipv6" {
				a, b = "2001:db8::1", "2001:db8::2"
			}
			slot.active, slot.endpoint = "", ""
			slot.paths = nodesapi.NodePaths{}
			p := nodesapi.AddressPath{Node: b, State: "ready"}
			if family == "ipv4" {
				slot.paths.IPv4 = p
			} else {
				slot.paths.IPv6 = p
			}
			pref, _ := json.Marshal(pathPreference{Mode: family, Active: family, Host: n.Host, Transport: n.Tunnel, Port: n.Port})
			if err := s.store.SetSetting(pathKey(n.ID), string(pref)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			until := time.Now().Add(30 * time.Second)
			s.pathOps.resolve = func(_ context.Context, _, f string) map[string]time.Time {
				if f != family {
					return nil
				}
				return map[string]time.Time{b: until, a: until}
			}
			s.pathOps.install = func(_ context.Context, _ string, ob map[string]any) error {
				if ob["settings"].(map[string]any)["address"] != a {
					t.Fatal("wrong installation")
				}
				return nil
			}
			s.cascadeChecks.matches = func(context.Context, string, map[string]any, bool) (bool, error) { return true, nil }
			var probes []string
			s.cascadeChecks.check = func(_ context.Context, ob map[string]any, _ int, _ nodesapi.CascadeAttempt, fresh bool) (time.Duration, error) {
				ip := ob["settings"].(map[string]any)["address"].(string)
				probes = append(probes, ip)
				if !fresh {
					t.Fatal("cold start reused session")
				}
				if ip != a {
					return 0, errors.New("offline")
				}
				return time.Millisecond, nil
			}
			got := s.observeNodePath(ctx, n)
			if !got.OK || slot.endpoint != a || len(probes) != 3 || probes[0] != b || probes[2] != a || got.LeaseUntil.Unix() != until.Unix() {
				t.Fatalf("no verified backup: %+v probes=%v", got, probes)
			}
		})
	}
}

func TestDNSPathGETDoesNotReplaceActive(t *testing.T) {
	for _, family := range []string{"ipv4", "ipv6"} {
		t.Run(family, func(t *testing.T) {
			s, slot, n := dnsPathFixture(t)
			n.Health = "alive"
			a, b := slot.endpoint, "192.0.2.2"
			if family == "ipv6" {
				a, b = "2001:db8::1", "2001:db8::2"
				slot.active, slot.endpoint = family, a
			}
			pref, _ := json.Marshal(pathPreference{Mode: family, Active: family, Host: n.Host, Transport: n.Tunnel, Port: n.Port})
			if err := s.store.SetSetting(pathKey(n.ID), string(pref)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			until := time.Now().Add(30 * time.Second)
			s.pathOps.resolve = func(_ context.Context, _, f string) map[string]time.Time {
				if f != family {
					return nil
				}
				return map[string]time.Time{b: until, a: until}
			}
			s.pathOps.install = func(_ context.Context, _ string, ob map[string]any) error {
				if ob["settings"].(map[string]any)["address"] != a {
					t.Fatal("wrong installation")
				}
				return nil
			}
			s.cascadeChecks.matches = func(context.Context, string, map[string]any, bool) (bool, error) { return true, nil }
			var probes []string
			s.cascadeChecks.check = func(_ context.Context, ob map[string]any, _ int, _ nodesapi.CascadeAttempt, _ bool) (time.Duration, error) {
				ip := ob["settings"].(map[string]any)["address"].(string)
				probes = append(probes, ip)
				if ip != a {
					return 0, errors.New("offline")
				}
				return time.Millisecond, nil
			}
			if got := s.observeNodePath(ctx, n); !got.OK {
				t.Fatalf("initial: %+v", got)
			}
			slot.checked = time.Time{}
			s.pathOps.discover = func(context.Context, string, string) nodesapi.NodePaths {
				p := nodesapi.AddressPath{Node: b, State: "ready"}
				if family == "ipv4" {
					return nodesapi.NodePaths{IPv4: p}
				}
				return nodesapi.NodePaths{IPv6: p}
			}
			w := httptest.NewRecorder()
			s.nodePath(w, httptest.NewRequestWithContext(ctx, "GET", "/api/nodes/path?id="+n.ID, nil))
			if w.Code != 200 || pathIP(slot.paths, family) != b {
				t.Fatal("inventory not refreshed", w.Code)
			}
			for i := range 3 {
				if i == 1 {
					e := slot.dns.entries[family]
					e.until = time.Now().Add(-time.Second)
					slot.dns.entries[family] = e
				}
				got := s.observeNodePath(ctx, n)
				if !got.OK || slot.endpoint != a || len(probes) != i+2 || probes[i+1] != a || got.LeaseUntil.Unix() != until.Unix() {
					t.Fatalf("inventory displaced active address: %+v probes=%v", got, probes)
				}
			}
		})
	}
}
