package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func firstSetupCore(t *testing.T) *xray.Client {
	t.Helper()
	bin := os.Getenv("XKIT_XRAY_BIN")
	if bin == "" {
		return startTestXray(t)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cmd := exec.CommandContext(t.Context(), bin, "run", "-config", "stdin:")
	// Provide a real router for managed AWG's ReplaceRules; the default
	// no-op router cannot confirm that its deny rule is live.
	cmd.Stdin = strings.NewReader(fmt.Sprintf(`{
		"api":{"tag":"api","listen":%q,"services":["HandlerService","RoutingService"]},
		"outbounds":[{"tag":"blackhole","protocol":"blackhole"}],
		"routing":{"rules":[{"type":"field","inboundTag":["unused-test-in"],"outboundTag":"blackhole"}]}
	}`, addr))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	xc, err := xray.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { xc.Close() })
	return xc
}

func firstSetupFixture(t *testing.T, id string) (*Server, store.Client) {
	t.Helper()
	s := NewServer(testStoreAPI(t), firstSetupCore(t), "test", "test.invalid")
	cl := store.Client{Email: firstEmail, UUID: newUUID(), SubID: randHex(8), Enabled: true}
	if err := s.store.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("pass_changed", "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("setup_protocols", id); err != nil {
		t.Fatal(err)
	}
	if err := s.saveProgress(setupProgress{Step: 3, Selected: []string{id}, Owner: clientStamp(&cl)}); err != nil {
		t.Fatal(err)
	}
	ib := store.Inbound{
		Tag: realityAnchorTag, Listen: "127.0.0.1", Port: 18441, Enabled: true, InSub: id == "reality",
		Protocol: "vless", Settings: `{"decryption":"none","clients":[]}`,
		Stream: fmt.Sprintf(`{"network":"tcp","security":"reality","realitySettings":{"target":"127.0.0.1:18440","serverNames":["test.invalid"],"privateKey":%q,"shortIds":[""]}}`, base64.RawURLEncoding.EncodeToString(randBytes(32))),
	}
	add := func() {
		t.Helper()
		if err := s.store.UpsertInbound(ib); err != nil {
			t.Fatal(err)
		}
		if s.xray.AddInbound(t.Context(), buildInboundJSON(ib)) != nil {
			t.Fatal("cannot start fixture inbound")
		}
	}
	add()
	if id == "hysteria2" || id == "xhttp" {
		ib.Tag, ib.Port, ib.InSub = firstTag(id), 18442, true
		ib.Stream = `{"network":"xhttp"}`
		if id == "hysteria2" {
			cert, key := testCertPEM(t)
			ib.Protocol, ib.Settings = "hysteria2", `{"clients":[]}`
			ib.Stream = fmt.Sprintf(`{"network":"hysteria","security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
		}
		add()
	}
	return s, cl
}

func expectSetupGate(t *testing.T, s *Server, action string, revision, want int) {
	t.Helper()
	w := httptest.NewRecorder()
	s.advanceSetup(w, httptest.NewRequest("POST", "/", nil), action, nil, revision)
	if w.Code != want {
		t.Fatalf("%s: got %d, want %d", action, w.Code, want)
	}
}

func TestFirstSetupLiveAccount(t *testing.T) {
	for _, id := range []string{"reality", "xhttp", "hysteria2"} {
		t.Run(id, func(t *testing.T) {
			s, cl := firstSetupFixture(t, id)
			tag, proto := firstTag(id), "vless"
			if id == "hysteria2" {
				proto = id
			}
			add := func(uuid string) {
				t.Helper()
				if s.xray.AddUserProto(t.Context(), tag, cl.Email, uuid, "", proto) != nil {
					t.Fatal("cannot add fixture account")
				}
			}
			replace := func(uuid string) {
				t.Helper()
				if s.xray.RemoveUser(t.Context(), tag, cl.Email) != nil {
					t.Fatal("cannot remove fixture account")
				}
				add(uuid)
			}
			add(newUUID())
			if draftCheck(t, s).OK {
				t.Fatal("unusable connection passed live check")
			}
			replace(cl.UUID)
			if !draftCheck(t, s).OK {
				t.Fatal("usable connection rejected")
			}
			replace(newUUID())
			expectSetupGate(t, s, "finish", 0, 409)
			replace(cl.UUID)
			expectSetupGate(t, s, "finish", 0, 200)
			checkClosedWizard(t, s)
		})
	}
}

func TestFirstSetupAccountDuringReconnect(t *testing.T) {
	s, cl := firstSetupFixture(t, "reality")
	if s.xray.AddUser(t.Context(), realityAnchorTag, cl.Email, newUUID(), "") != nil {
		t.Fatal("cannot add fixture account")
	}
	state, err := s.setupProgress()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/wizard/checklist", nil)
	done := make(chan error, 1)
	go func() { done <- s.xray.Reconnect() }()
	for range 16 {
		if s.firstSetupCheck(r, state).OK {
			t.Error("wrong account accepted during reconnect")
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if draftCheck(t, s).OK {
		t.Fatal("unusable connection passed live check")
	}
}

func TestFirstSetupLiveManagedAWG(t *testing.T) {
	s, cl := firstSetupFixture(t, "amnezia")
	cfg, err := s.store.GetAWGServer()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enabled, cfg.Managed, cfg.Port = true, true, 0 // match the unstarted device's port
	if err := s.store.SaveAWGServer(*cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertAWGPeer(store.AWGPeer{Email: cl.Email, Enabled: true, Address: "10.8.1.2/32"}); err != nil {
		t.Fatal(err)
	}
	peer, err := s.store.GetAWGPeer(cl.Email)
	if err != nil || peer == nil {
		t.Fatal("missing fixture peer")
	}
	state, err := s.setupProgress()
	if err != nil {
		t.Fatal(err)
	}
	state.AWGStarted = true
	state.Profiles = map[string]string{"amnezia": firstStamp(cfg), "peer": firstPeerStamp(peer)}
	if err := s.saveProgress(state); err != nil {
		t.Fatal(err)
	}
	// An owned profile and live SOCKS listener cannot replace a running device.
	s.awgMu.srv = &amnezia.Server{}
	m := &managedAWG{upstream: netip.MustParseAddrPort("127.0.0.1:18443"), password: randHex(16)}
	s.awgMu.managed = m
	data, err := json.Marshal(xray.ManagedAWGSOCKSInbound(m.upstream, m.password, []string{cl.Email}))
	if err != nil {
		t.Fatal(err)
	}
	if s.xray.AddInbound(t.Context(), string(data)) != nil {
		t.Fatal("cannot start managed SOCKS fixture")
	}
	if draftCheck(t, s).OK {
		t.Fatal("unusable connection passed live check")
	}
}

func checkClosedWizard(t *testing.T, s *Server) {
	t.Helper()
	w := httptest.NewRecorder()
	s.wizardChecklist(w, httptest.NewRequest("GET", "/api/wizard/checklist", nil))
	var body map[string]json.RawMessage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["checks"] == nil || body["results"] != nil {
		t.Fatal("closed wizard still uses the first-run checklist")
	}
}

func TestFirstSetupChecklistAfterSkip(t *testing.T) {
	s := NewServer(testStoreAPI(t), nil, "test", "test.invalid")
	cookie := setupLogin(t, s)
	if err := s.saveProgress(setupProgress{Step: 1, Revision: 1, Selected: []string{"reality"}}); err != nil {
		t.Fatal(err)
	}
	if setupRequest(t, s, cookie, "done", `{"revision":1,"skip":true}`).Code != 200 {
		t.Fatal("skip failed")
	}
	checkClosedWizard(t, s)
}
