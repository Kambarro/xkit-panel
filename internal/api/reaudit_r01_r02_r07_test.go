package api

// reaudit_r01_r02_r07_test.go — регрессии пакета «отзыв доступа + бот».
// Источник: reports/2026-12-04-followup-review/repro/internal/api/orchestrator_review_test.go.txt
// R-01: hy2-пересоздание inbound возвращало удалённого/отключённого клиента в clients[].
// R-02: DELETE возвращал 200 при провале revoke.
// R-07: бот не мог создать клиента на каскадном мастере (country обязателен).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/bot"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func r01LiveVless(t *testing.T) (*Server, string) {
	t.Helper()
	st := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(st, xc, "test", "test.local")
	p, err := nodesapi.FreeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	ib := store.Inbound{Tag: "review-vless", Protocol: "vless", Port: p, Listen: "127.0.0.1",
		Network: "tcp", Enabled: true,
		Settings: `{"clients":[],"decryption":"none"}`, Stream: `{"network":"tcp"}`}
	if err := st.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	if err := xc.AddInbound(context.Background(), buildInboundJSON(ib)); err != nil {
		t.Fatal(err)
	}
	email := "review@example.test"
	if err := st.UpsertClient(store.Client{Email: email, UUID: "11111111-2222-4333-8444-555555555555", SubID: "review-sub", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := srv.ProvisionClientAccess(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	if !inboundUserExists(t, srv, ib.Tag, email) {
		t.Fatal("setup user absent")
	}
	return srv, email
}

func r01LiveHy2(t *testing.T) (*Server, string, string) {
	t.Helper()
	st := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(st, xc, "test", "test.local")
	cert, key := testCertPEM(t)
	cj, _ := json.Marshal([]string{cert})
	kj, _ := json.Marshal([]string{key})
	p, err := nodesapi.FreeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	ib := store.Inbound{Tag: "review-hy2", Protocol: "hysteria2", Port: p, Listen: "127.0.0.1",
		Network: "hysteria", Security: "tls", Enabled: true,
		Settings: `{"version":2,"clients":[]}`,
		Stream:   fmt.Sprintf(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2},"tlsSettings":{"serverName":"test.local","alpn":["h3"],"certificates":[{"certificate":%s,"key":%s}]}}`, cj, kj)}
	if err := st.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	email := "review-hy2@example.test"
	if err := st.UpsertClient(store.Client{Email: email, UUID: "22222222-3333-4444-8555-666666666666", SubID: "review-hy2-sub", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.syncHysteria2Access(context.Background(), &ib); err != nil {
		t.Fatal(err)
	}
	if !inboundUserExists(t, srv, ib.Tag, email) {
		t.Fatal("setup user absent")
	}
	return srv, email, ib.Tag
}

func TestR01HysteriaDeleteActuallyRevokes(t *testing.T) {
	srv, email, tag := r01LiveHy2(t)
	w := httptest.NewRecorder()
	srv.deleteClient(w, httptest.NewRequest(http.MethodPost, "/api/clients/delete", strings.NewReader(fmt.Sprintf(`{"email":%q}`, email))))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if inboundUserExists(t, srv, tag, email) {
		t.Fatal("DELETE returned 200 and removed DB client but Hysteria live user STILL EXISTS")
	}
}

func TestR01HysteriaDisableActuallyRevokes(t *testing.T) {
	srv, email, tag := r01LiveHy2(t)
	w := httptest.NewRecorder()
	srv.toggleClient(w, httptest.NewRequest(http.MethodPost, "/api/clients/toggle", strings.NewReader(fmt.Sprintf(`{"email":%q,"enabled":false}`, email))))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if inboundUserExists(t, srv, tag, email) {
		t.Fatal("disable returned 200 and enabled=false but Hysteria live user STILL EXISTS")
	}
}

func TestR02DeleteAbortsOnRevokeFailure(t *testing.T) {
	srv, email := r01LiveVless(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // отменённый контекст: RemoveUser вернёт ошибку
	req := httptest.NewRequest(http.MethodPost, "/api/clients/delete", strings.NewReader(fmt.Sprintf(`{"email":%q}`, email))).WithContext(ctx)
	w := httptest.NewRecorder()
	srv.deleteClient(w, req)
	cl, _ := srv.store.GetClient(email)
	stillLive := inboundUserExists(t, srv, "review-vless", email)
	if w.Code == 200 || cl == nil {
		t.Fatalf("failed revoke: API=%d DB_client_exists=%v live_user_exists=%v; deletion must not claim success", w.Code, cl != nil, stillLive)
	}
}

func TestR07BotCreateWorksWithCascade(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "review-node", Country: "NL", Host: "127.0.0.1", Port: 443, Enabled: true, Health: "alive"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "example.test")
	b := bot.New("unused-synthetic-test", 1, st, "example.test")
	b.SetProvisionCreate(srv.ProvisionClientAccess)
	if err := b.CreateClient("cascade@example.test", 0, 0); err != nil {
		t.Fatalf("bot create fails on cascade master: %v", err)
	}
	cl, _ := st.GetClient("cascade@example.test")
	if cl == nil {
		t.Fatal("client row missing after bot create")
	}
	if cl.Country != "NL" {
		t.Fatalf("bot-created client country=%q, want default NL", cl.Country)
	}
}
