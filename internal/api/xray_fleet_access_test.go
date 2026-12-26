package api

import (
	"context"
	"fmt"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func fleetReadyInbound(t *testing.T, s *Server, proto string) store.Inbound {
	t.Helper()
	ib := store.Inbound{Tag: "test-" + proto, Protocol: proto, Port: 18612, Listen: "127.0.0.1", Enabled: true,
		Settings: `{"clients":[]}`, Stream: `{"network":"tcp"}`}
	switch proto {
	case "vless":
		ib.Settings = `{"clients":[],"decryption":"none"}`
	case "hysteria2":
		cert, key := testCertPEM(t)
		ib.Stream = fmt.Sprintf(`{"network":"hysteria","security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
	}
	if err := s.store.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	if err := s.xray.AddInbound(t.Context(), buildInboundJSON(ib)); err != nil {
		t.Fatal(err)
	}
	if !s.fleetMasterReady(t.Context()) {
		t.Fatal("empty inbound rejected")
	}
	return ib
}

func TestFleetReadyChecksRestoredAccounts(t *testing.T) {
	for _, proto := range []string{"vless", "trojan", "vmess", "hysteria2"} {
		t.Run(proto, func(t *testing.T) {
			s := fleetReadyServer(t)
			ib := fleetReadyInbound(t, s, proto)
			ctx := t.Context()
			cl := store.Client{Email: "client@example.org", UUID: newUUID(), SubID: "test", Enabled: true}
			if err := s.store.UpsertClient(cl); err != nil {
				t.Fatal(err)
			}
			if s.fleetMasterReady(ctx) {
				t.Error("live inbound without allowed client accepted")
			}
			add := func(id string) error { return s.xray.AddUserProto(ctx, ib.Tag, cl.Email, id, "", proto) }
			if err := add(newUUID()); err != nil {
				t.Fatal(err)
			}
			if proto == "hysteria2" {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				if _, _, err := s.syncHysteria2Access(canceled, &ib); err == nil {
					t.Fatal("expected failed recreation")
				}
			} else if err := add(cl.UUID); err == nil {
				t.Fatal("expected AddUser failure on duplicate email")
			}
			if s.fleetMasterReady(ctx) {
				t.Error("wrong credentials accepted after failed restore")
			}
			if proto == "hysteria2" {
				if _, _, err := s.syncHysteria2Access(ctx, &ib); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := s.xray.RemoveUser(ctx, ib.Tag, cl.Email); err != nil {
					t.Fatal(err)
				}
				if err := add(cl.UUID); err != nil {
					t.Fatal(err)
				}
			}
			if !s.fleetMasterReady(ctx) {
				t.Error("restored credentials rejected")
			}
		})
	}
}

func TestFleetReadyChecksClientAndSquadRestrictions(t *testing.T) {
	s := fleetReadyServer(t)
	ib := fleetReadyInbound(t, s, "vless")
	ctx := t.Context()
	cl := store.Client{Email: "restricted", UUID: newUUID(), SubID: "restricted", Enabled: true}
	if err := s.store.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertClient(store.Client{Email: "off", UUID: newUUID(), SubID: "off"}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertSquad(store.Squad{ID: "group", Name: "group", Inbounds: []string{"other"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.CompareAndSetClientSquad(cl.Email, cl.UUID, "", "group"); err != nil {
		t.Fatal(err)
	}
	if !s.fleetMasterReady(ctx) {
		t.Fatal("disabled or restricted client was required")
	}
	if err := s.store.SetClientProtocols(cl.Email, []string{ib.Tag}); err != nil {
		t.Fatal(err)
	}
	if s.fleetMasterReady(ctx) {
		t.Fatal("client override did not take priority")
	}
	if err := s.xray.AddUser(ctx, ib.Tag, cl.Email, cl.UUID, ""); err != nil {
		t.Fatal(err)
	}
	if !s.fleetMasterReady(ctx) {
		t.Fatal("permitted client missing after restore")
	}
	if _, err := s.store.DB().Exec(`UPDATE clients SET protocols='[' WHERE email=?`, cl.Email); err != nil {
		t.Fatal(err)
	}
	if s.fleetMasterReady(ctx) {
		t.Fatal("unreadable client policy treated as a restriction")
	}
}

func TestFleetReadyChecksVisionFlow(t *testing.T) {
	s := fleetReadyServer(t)
	ctx := t.Context()
	cert, key := testCertPEM(t)
	ib := store.Inbound{Tag: "vision", Protocol: "vless", Network: "tcp", Security: "tls", Port: 18613, Listen: "127.0.0.1", Enabled: true,
		Settings: `{"clients":[],"decryption":"none"}`,
		Stream:   fmt.Sprintf(`{"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)}
	if err := s.store.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	if err := s.xray.AddInbound(ctx, buildInboundJSON(ib)); err != nil {
		t.Fatal(err)
	}
	cl := store.Client{Email: "vision", UUID: newUUID(), SubID: "test", Enabled: true}
	if err := s.store.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if err := s.xray.AddUser(ctx, ib.Tag, cl.Email, cl.UUID, ""); err != nil {
		t.Fatal(err)
	}
	if s.fleetMasterReady(ctx) {
		t.Error("UUID without required Vision flow accepted")
	}
	if err := s.xray.RemoveUser(ctx, ib.Tag, cl.Email); err != nil {
		t.Fatal(err)
	}
	if err := s.xray.AddUser(ctx, ib.Tag, cl.Email, cl.UUID, "xtls-rprx-vision"); err != nil {
		t.Fatal(err)
	}
	if !s.fleetMasterReady(ctx) {
		t.Fatal("correctly restored Vision account rejected")
	}
}

func TestFleetReadyHy2FailedPersistence(t *testing.T) {
	s := fleetReadyServer(t)
	ib := fleetReadyInbound(t, s, "hysteria2")
	ctx := t.Context()
	cl := store.Client{Email: "hy2", UUID: newUUID(), SubID: "test", Enabled: true}
	if err := s.store.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	ib.Settings = `{"version":2,"clients":[{"email":"hy2","auth":"stale"}]}`
	if err := s.store.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.DB().Exec(`CREATE TRIGGER reject_sync BEFORE UPDATE ON inbounds BEGIN SELECT RAISE(FAIL,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.syncHysteria2Access(ctx, &ib); err == nil || !s.xray.HasInboundAccount(ctx, ib.Tag, cl.Email, cl.UUID, ib.Protocol) {
		t.Fatal("expected live restore followed by persistence failure")
	}
	if s.fleetMasterReady(ctx) {
		t.Fatal("live user accepted despite stale subscription auth after failed sync")
	}
}
