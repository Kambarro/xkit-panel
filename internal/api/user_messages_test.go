package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/notify"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNotificationMessages(t *testing.T) {
	s := testStoreAPI(t)
	srv := NewServer(s, nil, "test", "test.local")
	srv.SetWebhook(notify.NewWebhook(s))
	srv.webhookConfigure(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"url":""}`)))
	var msg string
	if err := s.DB().QueryRow(`SELECT message FROM events WHERE kind='webhook_config'`).Scan(&msg); err != nil || !strings.Contains(msg, "настройки уведомлений") {
		t.Errorf("событие настройки: %q, %v", msg, err)
	}
	w := httptest.NewRecorder()
	srv.webhookTest(w, httptest.NewRequest(http.MethodPost, "/", nil))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "адрес для уведомлений") {
		t.Errorf("проверка без адреса: %d %s", w.Code, w.Body)
	}
}

func TestAccessRollbackMessages(t *testing.T) {
	s := testStoreAPI(t)
	if err := s.UpsertClient(store.Client{Email: "a@example.com", UUID: "u", SubID: "s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertInbound(store.Inbound{Tag: "test-in", Protocol: "vless", Enabled: true, Settings: "{}", Stream: "{}"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(s, nil, "test", "test.local")
	for _, handler := range []http.HandlerFunc{srv.assignSquad, srv.setClientProtocols} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"email":"a@example.com"}`)))
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "откат выполнен не полностью") || !strings.Contains(w.Body.String(), "Xray недоступен") {
			t.Errorf("неполный откат: %d %s", w.Code, w.Body)
		}
	}
}

func TestTransportCheckConflictMessage(t *testing.T) {
	s := testStoreAPI(t)
	if err := s.UpsertNode(store.Node{ID: "test-node", Tunnel: "tcp-reality", Host: "node.example"}); err != nil {
		t.Fatal(err)
	}
	a := NewServer(s, nil, "test", "test.local").nodesAPI()
	a.SurveyRunning = func(id string) bool { return id == "test-node" }
	for _, handler := range []http.HandlerFunc{a.ChangeTransport, a.UpdateTunnel} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"id":"test-node","transport":"tcp"}`)))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "проверка транспортов ноды") {
			t.Errorf("ответ при проверке транспортов: %d %s", w.Code, w.Body)
		}
	}
}

func TestNodeTransferMessages(t *testing.T) {
	if _, err := new(balancer.Balancer).FailoverNode(t.Context(), "test-node", nil); err == nil || !strings.Contains(err.Error(), "перенести клиентов") {
		t.Errorf("ошибка переноса: %v", err)
	}
	s := testStoreAPI(t)
	srv := NewServer(s, nil, "test", "test.local")
	w := httptest.NewRecorder()
	srv.failoverNode(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"node_id":"test-node"}`)))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "перенос клиентов недоступен") {
		t.Errorf("ответ при недоступном контроллере: %d %s", w.Code, w.Body)
	}
}

func TestRollbackMissingSnapshotMessage(t *testing.T) {
	s := testStoreAPI(t)
	if err := s.AddEvent("test", "ok", "test", "{}"); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB().QueryRow(`SELECT id FROM events WHERE kind='test'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	NewServer(s, nil, "test", "test.local").rollbackEvent(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"id":`+id+`}`)))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "нет сохранённого состояния для отката") {
		t.Errorf("откат без сохранённого состояния: %d %s", w.Code, w.Body)
	}
}
