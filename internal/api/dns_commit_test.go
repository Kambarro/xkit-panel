package api

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
)

// scripts/test_dns_xray.py owns a private /usr, loopback and service manager.
func TestXrayDNSPowerLossHTTP(t *testing.T) {
	if os.Getenv("XKIT_DNS_HTTP_TEST") == "" || os.Getenv("TMPDIR") != "/mnt" || os.Getuid() != 0 {
		t.Skip("requires isolated DNS transaction runner")
	}
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	dir, err := os.Getwd()
	old := read("config.json")
	if err != nil || os.Getenv("PATH") != dir || read(masterConfigPath) != old {
		t.Fatal("not isolated")
	}
	fallback := httptest.NewUnstartedServer(nil)
	fallback.Listener.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	fallback.Listener = ln
	fallback.Config.ErrorLog = log.New(io.Discard, "", 0) // REALITY also opens decoy connections.
	fallback.StartTLS()
	defer fallback.Close()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fallback.Certificate().Raw})
	if err := os.WriteFile("ca.crt", cert, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", dir+"/ca.crt")
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	s.xray, err = xray.Dial("127.0.0.1:62789")
	if err != nil {
		t.Fatal(err)
	}
	defer s.xray.Close()
	s.SetController(balancer.NewController(s.store, s.xray))
	if err := s.realityAnchorAPI().EnsureAnchorDB(); err != nil {
		t.Fatal(err)
	}
	if !s.dnsMasterAccess(t.Context()) {
		t.Fatal("initial master access")
	}
	call := func(body string, code int) dnsPolicyResult {
		t.Helper()
		r := migrationRequest(body)
		r.URL.Path = "/api/server/dns/policy"
		owner(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		var result dnsPolicyResult
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body)
		}
		if result.State == "reconciled" && !strings.Contains(w.Body.String(), `"reverted":true`) {
			t.Fatal(w.Body)
		}
		return result
	}
	const reconcile = `{"action":"reconcile","scope":"master","id":"","confirm":true}`
	route := func(domain, want string) {
		t.Helper()
		got, err := s.xray.TestRoutingContext(t.Context(), &routercmd.RoutingContext{
			InboundTag: realityAnchorTag, Network: xnet.Network_TCP, TargetPort: 443, TargetDomain: domain,
		})
		if err != nil || got.GetOutboundTag() != want {
			t.Fatalf("route %s: got %q, want %q: %v", domain, got.GetOutboundTag(), want, err)
		}
	}
	for _, tc := range []struct {
		deny  bool
		block string
	}{{false, ""}, {true, ""}, {false, "changed.invalid"}, {true, "retry.invalid"}} {
		t.Logf("access failure=%t, new block=%q", tc.deny, tc.block)
		plan := call(`{"action":"preview","scope":"master","id":"","servers":["9.9.9.9"],"inherit":false}`, 200)
		call(`{"action":"apply","token":"`+plan.Token+`","confirm":true}`, 202)
		until := time.Now().Add(15 * time.Second)
		for s.dnsBusy.Load() && time.Now().Before(until) {
			time.Sleep(20 * time.Millisecond)
		}
		if r := call(`{"action":"result","token":"`+plan.Token+`"}`, 200); r.State != "unconfirmed" {
			t.Fatal(r.State)
		}
		d, err := s.store.ReadExitDNSDecision("")
		if err != nil || d.Voted || !strings.Contains(read(masterConfigPath), `"9.9.9.9"`) {
			t.Fatal("did not crash after applied", err)
		}
		pid := read("pid")
		call(`{"action":"reconcile","scope":"master","id":"","confirm":false}`, 400)
		if read("pid") != pid || read(masterConfigPath) == old {
			t.Fatal("unconfirmed rollback")
		}
		if s.xray.Reconnect() != nil || !s.dnsMasterAccess(t.Context()) {
			t.Fatal("candidate access")
		}
		if tc.block != "" {
			candidate := read(masterConfigPath)
			route(tc.block, "direct")
			req := migrationRequest(`{"always":{"block_domains":["` + tc.block + `"]}}`)
			req.URL.Path = "/api/routing/mode"
			owner(req)
			w := httptest.NewRecorder()
			s.Router().ServeHTTP(w, req)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"applied":false`) || !slices.Equal(s.store.AlwaysRules().BlockDomains, []string{tc.block}) {
				t.Fatalf("routing save HTTP %d: %s", w.Code, w.Body)
			}
			if read(masterConfigPath) != candidate || s.ctrl.DNSRoutingMatches(t.Context(), []byte(candidate)) {
				t.Fatal("expected frozen, stale routing")
			}
		}
		if !tc.deny {
			// Even a byte-identical rotation of either side breaks the exchange proof.
			for _, path := range []string{masterConfigPath, "/usr/local/etc/xray/.xkit-camo-" + d.Op + "/config.json"} {
				data := read(path)
				const saved = "/usr/local/etc/xray/saved"
				if err := os.Rename(path, saved); err != nil {
					t.Fatal(err)
				}
				for _, foreign := range []string{data, data + " "} {
					if err := os.WriteFile(path, []byte(foreign), 0600); err != nil {
						t.Fatal(err)
					}
					call(reconcile, 409)
					if read(path) != foreign || read("pid") != pid {
						t.Fatal("rotated file overwritten or restarted")
					}
				}
				if err := os.Rename(saved, path); err != nil {
					t.Fatal(err)
				}
			}
		} else {
			s.domain = "wrong.invalid"
			call(reconcile, 409)
			if pending, e := s.store.PendingExitDNS(""); e != nil || !pending || read(masterConfigPath) != old || read("pid") == pid {
				t.Fatal("access failure must retain the decision after rollback", e)
			}
			if tc.block != "" {
				route(tc.block, "blackhole") // hot even though the file is still frozen
			}
			s.domain = "example.com"
		}
		prior := read("pid")
		r := call(reconcile, 200)
		if tc.deny && read("pid") != prior {
			t.Fatal("restarted twice")
		}
		current := read(masterConfigPath)
		if r.State != "reconciled" || r.Scope != "master" || read("pid") == pid || !s.dnsMasterAccess(t.Context()) {
			t.Fatal("rollback or access not confirmed")
		}
		if tc.block == "" {
			if current != old {
				t.Fatal("original config not restored")
			}
		} else {
			var cfg struct{ DNS struct{ Servers []string } }
			if json.Unmarshal([]byte(current), &cfg) != nil || !slices.Equal(cfg.DNS.Servers, realXrayDNS(nil)) || !s.ctrl.DNSRoutingMatches(t.Context(), []byte(current)) {
				t.Fatal("reverted DNS and latest policy not persisted")
			}
			route(tc.block, "blackhole")
			route("allowed.invalid", "direct")
			old = current
		}
		if pending, e := s.store.PendingExitDNS(""); e != nil || pending {
			t.Fatal("decision stuck", e)
		}
		if got, e := s.store.EffectiveExitDNS(""); e != nil || len(got) != 0 {
			t.Fatal("published candidate", e)
		}
	}
	t.Log("routing-save-after-commit")
	{
		// A second operator can save a rule after the vote but before the
		// worker exits. The policy must be live before DNS reports success.
		login := httptest.NewRecorder()
		if !s.auth.Login(login, migrationRequest(`{}`), "admin", "pass12345") {
			t.Fatal("second fixture login")
		}
		mark := func(name string) {
			t.Helper()
			if err := os.WriteFile(name, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		mark("pause-on-commit")
		plan := call(`{"action":"preview","scope":"master","id":"","servers":["9.9.9.9"],"inherit":false}`, 200)
		call(`{"action":"apply","token":"`+plan.Token+`","confirm":true}`, 202)
		wait := func(done func() bool) {
			t.Helper()
			until := time.Now().Add(15 * time.Second)
			for !done() {
				if time.Now().After(until) {
					t.Fatal("commit barrier timeout")
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		wait(func() bool { _, e := os.Stat("vote-complete"); return e == nil || !s.dnsBusy.Load() })
		pid := read("pid")
		func() {
			defer mark("save-complete")
			if d, e := s.store.ReadExitDNSDecision(""); e != nil || !d.Voted || !s.dnsBusy.Load() {
				t.Fatal("missing open vote", e)
			}
			route("late.invalid", "direct")
			r := migrationRequest(`{"always":{"block_domains":["late.invalid"]}}`)
			r.URL.Path = "/api/routing/mode"
			for _, cookie := range login.Result().Cookies() {
				r.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			s.Router().ServeHTTP(w, r)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"applied":false`) || !slices.Equal(s.store.AlwaysRules().BlockDomains, []string{"late.invalid"}) {
				t.Fatalf("late policy not deferred: HTTP %d", w.Code)
			}
		}()
		wait(func() bool { return !s.dnsBusy.Load() })
		if r := call(`{"action":"result","token":"`+plan.Token+`"}`, 200); r.State != "applied" {
			t.Fatal(r.State)
		}
		var cfg struct{ DNS struct{ Servers []string } }
		raw := []byte(read(masterConfigPath))
		if json.Unmarshal(raw, &cfg) != nil || !slices.Equal(cfg.DNS.Servers, []string{"9.9.9.9"}) || read("pid") != pid {
			t.Fatal("DNS or PID changed during routing sync")
		}
		if !s.ctrl.DNSRoutingMatches(t.Context(), raw) {
			t.Error("DNS reported success with stale rules on disk")
		}
		route("late.invalid", "blackhole")
		route("allowed.invalid", "direct")
		if !s.dnsMasterAccess(t.Context()) {
			t.Fatal("master access not confirmed after routing sync")
		}
		t.Log("late rule verified on disk and live: blocked → blackhole, allowed → direct; DNS and PID preserved")
	}
}

func TestXrayDNSCommitLostAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name              string
		vote              bool
		result, errorWant error
		pending, applied  bool
	}{
		{"before-vote", false, nodesapi.ErrDNSUnconfirmed, nodesapi.ErrDNSUnconfirmed, true, false},
		{"after-vote", true, nodesapi.ErrDNSUnconfirmed, nodesapi.ErrDNSUnconfirmed, true, false},
		{"reverted", true, nodesapi.ErrDNSReverted, nodesapi.ErrDNSReverted, false, false},
		{"not-voted", false, nil, nodesapi.ErrDNSUnconfirmed, true, false},
		{"committed", true, nil, nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := testStoreAPI(t)
			s := &Server{store: st}
			p := store.ExitDNSPolicy{Master: []string{"9.9.9.9"}}
			tx := &dnsCommit{store: st, after: p}
			proof := store.ExitDNSProof{Op: strings.Repeat("A", 26), Old: strings.Repeat("0", 64), Candidate: strings.Repeat("1", 64), Target: strings.Repeat("2", 64)}
			if err := tx.prepare(proof, ""); err != nil {
				t.Fatal(err)
			}
			if tc.vote {
				if err := tx.vote(); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.finish(tc.result); !errors.Is(err, tc.errorWant) {
				t.Fatal(err)
			}
			if pending, err := st.PendingExitDNS(""); err != nil || pending != tc.pending {
				t.Fatal(pending, err)
			}
			if got, err := st.EffectiveExitDNS(""); err != nil || tc.applied != slices.Equal(got, p.Master) {
				t.Fatal(got, err)
			}
			if tc.pending {
				if err := s.commitXrayDNS(t.Context(), "", p.Master, "stamp", store.ExitDNSPolicy{}, p, nil); !errors.Is(err, nodesapi.ErrDNSUnconfirmed) {
					t.Fatal("second vote", err)
				}
				if err := s.reconcileDNSDecision(t.Context(), ""); !errors.Is(err, nodesapi.ErrDNSUnconfirmed) {
					t.Fatal("offline reconcile", err)
				}
				if pending, err := st.PendingExitDNS(""); err != nil || !pending {
					t.Fatal("lost decision")
				}
			}
		})
	}
}
