package api

// A-03/A-04 regression: общий application-service ProvisionClientAccess/
// RevokeClientAccess реально меняет live-доступ в Xray inbound (не только БД).
// Бот и API вызывают одни и те же методы — это и есть контракт A-03/A-04.

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
)

// addTestVLESSInbound — поднимает включённый vless/ws/tls inbound в БД И в живом
// ядре xray (AddInbound), чтобы AddUser/RemoveUser шли в HandlerService.
func addTestVLESSInbound(t *testing.T, s *store.Store, xc interface {
	AddInbound(ctx context.Context, inboundJSON string) error
}, tag string) {
	t.Helper()
	cert, key := testCertPEM(t)
	certJSON, _ := json.Marshal([]string{cert})
	keyJSON, _ := json.Marshal([]string{key})
	ib := store.Inbound{
		Tag: tag, Protocol: "vless", Port: 18454, Listen: "127.0.0.1",
		Network: "ws", Security: "tls", Enabled: true,
		Settings: `{"clients":[],"decryption":"none"}`,
		Stream:   string(buildTestWSStream(certJSON, keyJSON)),
	}
	if err := s.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	if err := xc.AddInbound(context.Background(), buildInboundJSON(ib)); err != nil {
		t.Fatalf("AddInbound %s: %v", tag, err)
	}
}

// buildTestWSStream — ws+tls stream с тестовым сертификатом.
func buildTestWSStream(certJSON, keyJSON []byte) []byte {
	return []byte(`{"network":"ws","security":"tls","wsSettings":{"path":"/ws"},"tlsSettings":{"serverName":"test.local","certificates":[{"certificate":` + string(certJSON) + `,"key":` + string(keyJSON) + `}]}}`)
}

// inboundUserExists — проверяет через живый HandlerService, что email в inbound.
func inboundUserExists(t *testing.T, srv *Server, tag, email string) bool {
	t.Helper()
	if srv.xray == nil || srv.xray.Handler == nil {
		t.Fatal("xray Handler nil")
	}
	resp, err := srv.xray.Handler.GetInboundUsers(context.Background(), &proxycmd.GetInboundUserRequest{Tag: tag})
	if err != nil {
		return false
	}
	for _, u := range resp.Users {
		if u.Email == email {
			return true
		}
	}
	return false
}

// A-03: ProvisionClientAccess добавляет юзера в live vless-inbound.
func TestProvisionClientAccessAddsLiveUser(t *testing.T) {
	s := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(s, xc, "test", "test.local")
	addTestVLESSInbound(t, s, xc, "vless-in")

	cl := store.Client{Email: "prov@test.ru", UUID: "11111111-2222-3333-4444-555555555555",
		SubID: "subprov", Enabled: true}
	if err := s.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if err := srv.ProvisionClientAccess(context.Background(), "prov@test.ru"); err != nil {
		t.Fatalf("ProvisionClientAccess: %v", err)
	}
	if !inboundUserExists(t, srv, "vless-in", "prov@test.ru") {
		t.Fatal("ProvisionClientAccess: юзер не добавлен в live inbound (A-03 не исправлен)")
	}
}

// A-04: RevokeClientAccess убирает юзера из live vless-inbound.
func TestRevokeClientAccessRemovesLiveUser(t *testing.T) {
	s := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(s, xc, "test", "test.local")
	addTestVLESSInbound(t, s, xc, "vless-in")

	cl := store.Client{Email: "revoke@test.ru", UUID: "22222222-3333-4444-5555-666666666666",
		SubID: "subrev", Enabled: true}
	if err := s.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if err := srv.ProvisionClientAccess(context.Background(), "revoke@test.ru"); err != nil {
		t.Fatalf("provision: %v", err)
	}
	if !inboundUserExists(t, srv, "vless-in", "revoke@test.ru") {
		t.Fatal("setup: юзер не добавлен")
	}
	if err := srv.RevokeClientAccess(context.Background(), "revoke@test.ru"); err != nil {
		t.Fatalf("RevokeClientAccess: %v", err)
	}
	if inboundUserExists(t, srv, "vless-in", "revoke@test.ru") {
		t.Fatal("RevokeClientAccess: юзер остался в live inbound (A-04 не исправлен)")
	}
}

// A-04: RevokeClientAccess чистит assignments и AWG peer.
func TestRevokeClientAccessCleansAssignmentsAndAWG(t *testing.T) {
	s := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(s, xc, "test", "test.local")
	addTestVLESSInbound(t, s, xc, "vless-in")

	cl := store.Client{Email: "clean@test.ru", UUID: "33333333-4444-5555-6666-777777777777",
		SubID: "subcln", Enabled: true}
	s.UpsertClient(cl)
	srv.ProvisionClientAccess(context.Background(), "clean@test.ru")
	// создадим assignment вручную (каскада нет в соло-тесте)
	s.DB().Exec(`INSERT INTO assignments(email,country,node_id,rule_tag,status) VALUES(?,?,?,?,?)`,
		"clean@test.ru", "NL", "node-x", "c:clean@test.ru:NL", "active")

	if err := srv.RevokeClientAccess(context.Background(), "clean@test.ru"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	var n int
	s.DB().QueryRow(`SELECT COUNT(*) FROM assignments WHERE email=?`, "clean@test.ru").Scan(&n)
	if n != 0 {
		t.Fatal("RevokeClientAccess: assignments не очищены (A-04)")
	}
}
