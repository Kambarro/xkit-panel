package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func firstAction(t *testing.T, s *Server, action string, ids ...string) int {
	t.Helper()
	state, err := s.setupProgress()
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.advanceSetup(w, httptest.NewRequest("POST", "/api/wizard/protocols", nil), action, ids, state.Revision)
	if w.Code != 200 {
		t.Log(w.Code, w.Body.String())
	}
	return w.Code
}

func confirmFirst(t *testing.T, s *Server, ids ...string) int {
	t.Helper()
	if status := firstAction(t, s, "prepare", ids...); status != 200 {
		return status
	}
	return firstAction(t, s, "apply")
}

func TestFirstOwnershipDraftDoesNotClaimManualPreset(t *testing.T) {
	for _, id := range []string{"xhttp", "hysteria2"} {
		t.Run(id, func(t *testing.T) {
			t.Setenv("XKIT_DB", t.TempDir()+"/panel.db")
			st := testStoreAPI(t)
			s := NewServer(st, nil, "test", "test.local")
			if err := st.SetSetting("pass_changed", "1"); err != nil {
				t.Fatal(err)
			}
			if firstAction(t, s, "draft", id) != 200 {
				t.Fatal("draft")
			}
			p := protoPresets[id]
			manual := store.Inbound{Tag: firstTag(id), Port: p.BasePort, Protocol: p.Protocol, Network: p.Network, Security: p.Security, Enabled: true, InSub: true}
			if err := st.UpsertInbound(manual); err != nil {
				t.Fatal(err)
			}
			before := st.GetSetting("wizard_progress", "")
			for _, choice := range []string{id, "reality"} {
				if confirmFirst(t, s, choice) != 409 {
					t.Error("manual preset admitted")
				}
			}
			if got, err := st.GetInbound(manual.Tag); err != nil || got == nil || *got != manual || before != st.GetSetting("wizard_progress", "") {
				t.Fatal("foreign installation or draft changed")
			}
		})
	}
}

// Run only with private network and mounts: Xray CLI, test.local certificate
// under /etc/letsencrypt/live and a disposable /usr/local/etc/xray/config.json.
func firstLiveServer(t *testing.T) *Server {
	t.Helper()
	if os.Getenv("XKIT_FIRST_NETNS") != "1" {
		t.Skip("requires isolated setup namespace")
	}
	prepareRealityFlowTest(t)
	t.Setenv("XKIT_DB", t.TempDir()+"/panel.db")
	s := NewServer(testStoreAPI(t), firstSetupCore(t), "test", "test.local")
	if err := s.store.SetSetting("pass_changed", "1"); err != nil {
		t.Fatal(err)
	}
	if created, errs := s.applyProtocolPresets(httptest.NewRequest("POST", "/", nil), []string{"reality"}, ""); len(errs) > 0 || len(created) != 1 {
		t.Fatalf("anchor: %v", errs)
	}
	return s
}

func TestFirstOwnershipAWG(t *testing.T) {
	for _, scenario := range []string{"failed-then-manual", "reconfigured", "back", "changed-peer", "access"} {
		t.Run(scenario, func(t *testing.T) {
			s := firstLiveServer(t)
			s.SetController(balancer.NewController(s.store, s.xray))
			defer func() {
				if err := s.applyAWGPreset(httptest.NewRequest("POST", "/", nil), false); err != nil {
					t.Error(err)
				}
			}()
			if scenario == "failed-then-manual" {
				ln, err := net.ListenPacket("udp4", "0.0.0.0:443")
				if err != nil {
					t.Fatal(err)
				}
				status := confirmFirst(t, s, "amnezia")
				ln.Close()
				if status != 503 {
					t.Fatal("expected occupied port to prevent startup")
				}
				if state, err := s.setupProgress(); err != nil || state.AWGStarted {
					t.Error("premature AWG claim")
				}
				if cfg, err := s.store.GetAWGServer(); err != nil || cfg.Enabled || cfg.PrivateKey != "" {
					t.Error("failed start persisted")
				}
			} else if confirmFirst(t, s, "amnezia") != 200 {
				t.Fatal("AWG prepare")
			}
			if scenario == "access" {
				cfg, err := s.store.GetAWGServer()
				if err != nil {
					t.Fatal(err)
				}
				state, err := s.setupProgress()
				if err != nil {
					t.Fatal(err)
				}
				setMode := func(managed bool) {
					t.Helper()
					cfg.Managed = managed
					state.Profiles["amnezia"] = firstStamp(cfg)
					if s.store.SaveAWGServer(*cfg) != nil || s.saveProgress(state) != nil {
						t.Fatal("cannot set fixture mode")
					}
				}
				setMode(false)
				if draftCheck(t, s).OK {
					t.Fatal("accepted disabled managed mode with a matching stamp")
				}
				s.awgMu.Lock()
				m := s.awgMu.managed
				s.awgMu.managed = nil
				s.awgMu.Unlock()
				accepted := draftCheck(t, s).OK
				s.awgMu.Lock()
				s.awgMu.managed = m
				s.awgMu.Unlock()
				setMode(true)
				if accepted {
					t.Fatal("accepted unmanaged AWG")
				}
				if !draftCheck(t, s).OK {
					t.Fatal("managed AWG unavailable")
				}
				if err := s.xray.RemoveInbound(t.Context(), xray.ManagedAWGInboundTag); err != nil {
					t.Fatal(err)
				}
				if firstAction(t, s, "finish") != 409 {
					t.Fatal("missing SOCKS accepted")
				}
				wrong := xray.ManagedAWGSOCKSInbound(m.upstream, randHex(16), []string{firstEmail})
				if err := s.xray.AddInbound(t.Context(), string(marshalJSONLogged(wrong))); err != nil {
					t.Fatal("could not install replacement SOCKS")
				}
				if firstAction(t, s, "finish") != 409 {
					t.Fatal("foreign SOCKS with the same tag accepted")
				}
				if err := s.xray.RemoveInbound(t.Context(), xray.ManagedAWGInboundTag); err != nil {
					t.Fatal(err)
				}
				s.reconcileManagedAWG(t.Context())
				if firstAction(t, s, "finish") != 200 {
					t.Fatal("restored SOCKS unavailable")
				}
				return
			}
			if scenario == "changed-peer" {
				if _, err := s.store.DB().Exec(`UPDATE awg_peers SET preshared_key='replaced' WHERE email=?`, firstEmail); err != nil {
					t.Fatal(err)
				}
				if draftCheck(t, s).OK {
					t.Error("accepted changed peer")
				}
				if confirmFirst(t, s, "reality") != 409 || s.awgMu.srv == nil || !s.awgMu.srv.Running() {
					t.Fatal("took over changed peer")
				}
				return
			}
			if scenario == "back" {
				if confirmFirst(t, s, "reality") != 200 {
					t.Fatal("back")
				}
				if live, err := s.xray.HasInboundTag(t.Context(), xray.ManagedAWGInboundTag); err != nil || live || s.awgMu.srv != nil {
					t.Fatal("still running")
				}
				if confirmFirst(t, s, "amnezia") != 200 {
					t.Fatal("reselect")
				}
				if live, err := s.xray.HasInboundTag(t.Context(), xray.ManagedAWGInboundTag); err != nil || !live || s.awgMu.srv == nil || !s.awgMu.srv.Running() {
					t.Fatal("not running")
				}
				return
			}
			w := httptest.NewRecorder()
			s.awgEnable(w, httptest.NewRequest("POST", "/api/amnezia/enable", strings.NewReader(`{"enabled":true,"port":23456}`)))
			if w.Code != 200 || s.awgMu.srv == nil || !s.awgMu.srv.Running() {
				t.Fatal("manual start:", w.Code, w.Body.String())
			}
			manual := s.awgMu.srv
			if confirmFirst(t, s, "reality") != 409 {
				t.Error("accepted manual AWG")
			}
			if got, err := s.store.GetAWGServer(); err != nil || !got.Enabled || got.Port != 23456 || s.awgMu.srv != manual || !manual.Running() {
				t.Fatal("stopped or changed manual AWG")
			}
		})
	}
}

func TestFirstOwnershipRefusesReplacedOrLostPreset(t *testing.T) {
	for _, change := range []string{"config", "deleted", "channel", "live-replacement", "lost-write"} {
		t.Run(change, func(t *testing.T) {
			s := firstLiveServer(t)
			if confirmFirst(t, s, "xhttp", "hysteria2") != 200 {
				t.Fatal("prepare")
			}
			tag := firstTag("hysteria2")
			ib, err := s.store.GetInbound(tag)
			if err != nil || ib == nil {
				t.Fatal("missing hy2")
			}
			switch change {
			case "config":
				ib.Stream = strings.Replace(ib.Stream, `"serverName":"test.local"`, `"serverName":"changed.local"`, 1)
				if !strings.Contains(ib.Stream, "changed.local") {
					t.Fatal("test fixture")
				}
				err = s.store.UpsertInbound(*ib)
			case "deleted":
				err = s.store.DeleteInbound(tag)
			case "channel":
				err = s.xray.RemoveInbound(t.Context(), tag)
			case "live-replacement":
				if err := s.xray.RemoveInbound(t.Context(), tag); err != nil {
					t.Fatal(err)
				}
				other := store.Inbound{Tag: tag, Protocol: "vless", Port: 19678, Listen: "127.0.0.1", Network: "tcp", Settings: `{"clients":[],"decryption":"none"}`, Stream: `{"network":"tcp"}`}
				err = s.xray.AddInbound(t.Context(), buildInboundJSON(other))
			case "lost-write":
				_, err = s.store.DB().Exec(`CREATE TRIGGER lose_row AFTER UPDATE OF in_sub ON inbounds WHEN NEW.tag='preset-hysteria2' BEGIN DELETE FROM inbounds WHERE tag=NEW.tag; END`)
			}
			if err != nil {
				t.Fatal(err)
			}
			if confirmFirst(t, s, "reality") < 400 {
				t.Fatal("reported success")
			}
			if s.store.GetSetting("setup_protocols", "") != "xhttp,hysteria2" {
				t.Fatal("committed failed selection")
			}
			if change != "lost-write" {
				if !s.firstAccountLive(t.Context(), firstTag("xhttp")) {
					t.Error("changed sibling before checking ownership")
				}
				if change == "config" {
					got, err := s.store.GetInbound(tag)
					if err != nil || got == nil || *got != *ib || !s.firstAccountLive(t.Context(), tag) {
						t.Fatal("changed replacement")
					}
				}
			}
		})
	}
}

func TestFirstOwnershipPartialApplyRetry(t *testing.T) {
	s := firstLiveServer(t)
	ids := []string{"reality", "xhttp", "hysteria2", "amnezia"}
	s.SetController(balancer.NewController(s.store, s.xray))
	if _, err := s.store.DB().Exec(`CREATE TRIGGER fail_awg BEFORE UPDATE ON awg_server BEGIN SELECT RAISE(ABORT, 'managed AWG unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if confirmFirst(t, s, ids...) != 503 {
		t.Fatal("expected AWG write failure")
	}
	if _, err := s.store.DB().Exec(`DROP TRIGGER fail_awg`); err != nil {
		t.Fatal(err)
	}
	old, err := s.store.GetInbound(firstTag("xhttp"))
	if err != nil || old == nil {
		t.Fatal("missing partial profile")
	}
	s = NewServer(s.store, s.xray, "test", s.domain)
	s.SetController(balancer.NewController(s.store, s.xray))
	defer s.applyAWGPreset(httptest.NewRequest("POST", "/", nil), false)
	if confirmFirst(t, s, ids...) != 200 {
		t.Fatal("retry failed")
	}
	if got, err := s.store.GetInbound(old.Tag); err != nil || got == nil || *got != *old {
		t.Fatal("retry replaced profile")
	}
	state, err := s.setupProgress()
	if err != nil || !s.firstSetupCheck(httptest.NewRequest("GET", "/", nil), state).OK {
		t.Fatal("not all four profiles usable")
	}
}

func TestFirstOwnershipHy2InterruptedProvision(t *testing.T) {
	s := firstLiveServer(t)
	db := s.store.DB()
	if _, err := db.Exec(`CREATE TABLE before_provision (draft TEXT, settings TEXT, stream TEXT);
		CREATE TRIGGER capture_draft BEFORE UPDATE OF settings ON inbounds
		WHEN NEW.tag='preset-hysteria2' AND OLD.settings<>NEW.settings
		BEGIN INSERT INTO before_provision SELECT value, OLD.settings, OLD.stream FROM settings WHERE key='wizard_progress'; END;
		CREATE TRIGGER fail_selection BEFORE INSERT ON settings WHEN NEW.key='setup_protocols'
		BEGIN SELECT RAISE(ABORT, 'selection unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if confirmFirst(t, s, "hysteria2") != 503 {
		t.Fatal("expected selection save failure")
	}
	if _, err := db.Exec(`DROP TRIGGER fail_selection`); err != nil {
		t.Fatal(err)
	}
	s = NewServer(s.store, s.xray, "test", s.domain)
	state, err := s.setupProgress()
	if err != nil || state.Step != 1 || s.store.GetSetting("setup_protocols", "") != "" {
		t.Fatal("failed prepare advanced")
	}
	cl, err := s.store.GetClient(firstEmail)
	if err != nil || cl == nil || state.Owner != clientStamp(cl) {
		t.Fatal("missing owner")
	}
	ib, err := s.store.GetInbound(firstTag("hysteria2"))
	if err != nil || ib == nil || !strings.Contains(ib.Settings, cl.UUID) || !s.firstAccountLive(t.Context(), ib.Tag) {
		t.Fatal("failure did not follow live and persisted provisioning")
	}
	old := *ib
	var draft string
	if err := db.QueryRow(`SELECT draft, settings, stream FROM before_provision`).Scan(&draft, &old.Settings, &old.Stream); err != nil {
		t.Fatal(err)
	}
	if draft != s.store.GetSetting("wizard_progress", "") || state.Profiles["hysteria2"] != firstStamp(&old) || state.Profiles[firstHy2Next] != firstStamp(ib) || strings.Contains(draft, cl.UUID) {
		t.Fatal("transition was not journaled before settings changed")
	}
	if err := s.store.UpsertInbound(old); err != nil || !s.resumeFirstHy2(&state) || state.Profiles["hysteria2"] != firstStamp(&old) {
		t.Fatal("old snapshot rejected")
	}
	foreign := *ib
	foreign.Settings = strings.Replace(ib.Settings, cl.UUID, newUUID(), 1)
	if err := s.store.UpsertInbound(foreign); err != nil {
		t.Fatal(err)
	}
	if confirmFirst(t, s, "reality") != 409 {
		t.Fatal("adopted foreign settings during recovery")
	}
	if got, err := s.store.GetInbound(ib.Tag); err != nil || got == nil || *got != foreign {
		t.Fatal("changed foreign profile")
	}
	if err := s.store.UpsertInbound(*ib); err != nil {
		t.Fatal(err)
	}
	if confirmFirst(t, s, "hysteria2") != 200 {
		t.Fatal("retry failed after provisioning")
	}
	if got, err := s.setupProgress(); err != nil || got.Step != 3 || got.Owner != state.Owner || got.Profiles[firstHy2Next] != "" ||
		got.Profiles["hysteria2"] != firstStamp(ib) || !s.firstAccountLive(t.Context(), ib.Tag) {
		t.Fatal("retry did not commit the same live profile")
	}
}

func TestFirstOwnershipInterruptedCreate(t *testing.T) {
	s := firstLiveServer(t)
	if _, err := s.store.DB().Exec(`CREATE TRIGGER replace_row AFTER INSERT ON inbounds WHEN NEW.tag='preset-hysteria2' BEGIN UPDATE inbounds SET port=19678 WHERE tag=NEW.tag; END`); err != nil {
		t.Fatal(err)
	}
	if confirmFirst(t, s, "hysteria2") < 400 {
		t.Fatal("claimed changed inbound after create")
	}
	if state, err := s.setupProgress(); err != nil || state.Profiles["hysteria2"] != "" || state.Owner != "" {
		t.Error("unexpected claim")
	}
}

func TestFirstOwnershipBackAndReselect(t *testing.T) {
	s := firstLiveServer(t)
	if confirmFirst(t, s, "xhttp", "hysteria2") != 200 {
		t.Fatal("initial prepare")
	}
	cl, err := s.store.GetClient(firstEmail)
	if err != nil || cl == nil {
		t.Fatal("missing admin")
	}
	links := map[string]string{}
	check := func(on bool) {
		t.Helper()
		anchor, err := s.store.GetInbound(realityAnchorTag)
		if err != nil || anchor == nil || !anchor.Enabled || anchor.InSub == on || !s.firstAccountLive(t.Context(), realityAnchorTag) {
			t.Fatal("REALITY was stopped or published incorrectly")
		}
		for _, id := range []string{"xhttp", "hysteria2"} {
			tag := firstTag(id)
			ib, err := s.store.GetInbound(tag)
			if err != nil || ib == nil {
				t.Fatal("missing preset", id)
			}
			live, err := s.xray.HasInboundTag(t.Context(), tag)
			if err != nil || live != on || s.firstAccountLive(t.Context(), tag) != on || ib.Enabled != on || ib.InSub != on {
				t.Errorf("%s want on=%t: live=%t enabled=%t inSub=%t err=%v", id, on, live, ib.Enabled, ib.InSub, err)
			}
			link := subLinkForTag(t, s.store, tag, cl.UUID, firstEmail)
			if (link != "") != on || (on && links[id] != "" && links[id] != link) {
				t.Error("subscription changed", id)
			}
			if !on {
				addr := fmt.Sprintf("127.0.0.1:%d", ib.Port)
				if id == "xhttp" {
					ln, err := net.Listen("tcp", addr)
					if err != nil {
						t.Error("XHTTP not closed", err)
					} else {
						ln.Close()
					}
				} else {
					ln, err := net.ListenPacket("udp", addr)
					if err != nil {
						t.Error("Hysteria2 not closed", err)
					} else {
						ln.Close()
					}
				}
				continue
			}
			links[id] = link
			if id == "hysteria2" {
				var stream map[string]any
				if err := json.Unmarshal([]byte(ib.Stream), &stream); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				code, err := hy2AuthProbe(ctx, "127.0.0.1", ib.Port, s.domain, cl.UUID, hy2ObfsPassword(stream))
				cancel()
				if err != nil || code != 233 {
					t.Fatalf("auth %d: %v", code, err)
				}
				if strings.Contains(s.store.GetSetting("wizard_progress", ""), hy2ObfsPassword(stream)) {
					t.Fatal("secret in draft")
				}
			}
		}
	}
	check(true)
	s = NewServer(s.store, s.xray, "test", s.domain)
	if firstAction(t, s, "draft", "reality") != 200 || confirmFirst(t, s, "reality") != 200 {
		t.Fatal("back")
	}
	check(false)
	if confirmFirst(t, s, "xhttp", "hysteria2") != 200 {
		t.Fatal("reselect")
	}
	check(true)
}
func (s *Server) firstAccountLive(ctx context.Context, tag string) bool {
	cl, err := s.store.GetClient(firstEmail)
	if err != nil || cl == nil || !cl.Enabled {
		return false
	}
	ib, err := s.store.GetInbound(tag)
	return err == nil && ib != nil && s.xray.HasInboundAccount(ctx, tag, firstEmail, cl.UUID, ib.Protocol)
}
