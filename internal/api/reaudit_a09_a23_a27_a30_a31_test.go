package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// A-09: generateUniqueNodeID выдаёт уникальные ID (crypto-random suffix +
// проверка коллизии через NodeExists). Прежний ID node-<country>-<unix%10000>
// сталкивался у двух нод одной страны в одну секунду и перезаписывал первую.
func TestGenerateUniqueNodeID(t *testing.T) {
	s := testStoreAPI(t)
	id1, err := generateUniqueNodeID(s, "de")
	if err != nil {
		t.Fatalf("id1: %v", err)
	}
	if !strings.HasPrefix(id1, "node-de-") {
		t.Fatalf("id1 format: %s", id1)
	}
	id2, err := generateUniqueNodeID(s, "de")
	if err != nil {
		t.Fatalf("id2: %v", err)
	}
	if id1 == id2 {
		t.Fatalf("два ID совпали: %s — коллизия не устранена", id1)
	}
	// оба ID не существуют в БД (генератор проверил)
	for _, id := range []string{id1, id2} {
		ok, err := s.NodeExists(id)
		if err != nil {
			t.Fatalf("NodeExists %s: %v", id, err)
		}
		if ok {
			t.Fatalf("сгенерированный ID %s уже есть в БД", id)
		}
	}
	// вставим id1 и убедимся, что генератор не вернёт его снова
	if err := s.UpsertNode(store.Node{ID: id1, Country: "DE", Host: "1.2.3.4", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	id3, err := generateUniqueNodeID(s, "de")
	if err != nil {
		t.Fatalf("id3: %v", err)
	}
	if id3 == id1 {
		t.Fatalf("генератор вернул уже занятый ID %s — коллизия не обработана", id1)
	}
}

// A-09: generateUniqueNodeID обрабатывает пустую страну.
func TestGenerateUniqueNodeIDEmptyCountry(t *testing.T) {
	s := testStoreAPI(t)
	id, err := generateUniqueNodeID(s, "")
	if err != nil {
		t.Fatalf("empty country: %v", err)
	}
	if !strings.HasPrefix(id, "node-node-") {
		t.Fatalf("empty country fallback: %s", id)
	}
}

// A-23: addMasterOutbound возвращает ошибку при провале записи outbound.
// Прежде функция возвращала void — caller безусловно ставил provisionSetDone
// с пустым error, хотя master outbound не установлен.
func TestAddMasterOutboundReturnsErrorOnWriteFailure(t *testing.T) {
	s := testStoreAPI(t)
	readOnlyMasterConfig(t) // конфиг только для чтения → writeMasterConfigAtomic упадёт
	srv := NewServer(s, nil, "test", "test.local")
	tp := tunnel.Params{
		Transport:  tunnel.TCPReality,
		Host:       "1.2.3.4",
		Port:       443,
		UUID:       "b831381d-6324-4d53-ad4f-8cda48b30811",
		PublicKey:  "pubkey-test",
		PrivateKey: "privkey-test",
		ShortID:    "abcd1234",
		SNI:        "1.2.3.4",
	}
	err := srv.addMasterOutbound("node-test", tp)
	if err == nil {
		t.Fatal("addMasterOutbound вернул nil при ошибке записи config — A-23 не устранён")
	}
	// error event должен быть записан
	evs, _ := s.RecentEvents(20)
	foundErr := false
	for _, e := range evs {
		if e["kind"] == "node_provision" && e["severity"] == "error" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatal("нет node_provision error event при провале outbound")
	}
}

// A-27: POST /api/routing/mode с невалидным Always (при валидном Mode) → 400,
// при этом Mode НЕ сохраняется в БД. Прежде mode сохранялся до валидации Always,
// а SyncRulesNow пропускался — БД изменена, live routing старый.
func TestRoutingModeValidatesAllBeforeApply(t *testing.T) {
	s := testStoreAPI(t)
	srv := NewServer(s, nil, "test", "test.local")
	// исходный режим — solo
	if err := s.SetRoutingMode("solo"); err != nil {
		t.Fatal(err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/routing/mode", strings.NewReader(body))
		w := httptest.NewRecorder()
		srv.routingMode(w, req)
		return w
	}
	// Mode=ru-direct (валидный) + Always с недопустимым доменом (с пробелом)
	w := post(`{"mode":"ru-direct","always":{"proxy_domains":["bad domain with spaces"]}}`)
	if w.Code != 400 {
		t.Fatalf("невалидный Always: %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
	// Mode НЕ должен был сохраниться — остался solo
	if got := s.RoutingMode(); got != "solo" {
		t.Fatalf("Mode сохранён при провале валидации: %q, want solo (частичный apply)", got)
	}
}

// A-27: валидный запрос применяет все поля.
func TestRoutingModeValidRequestAppliesAll(t *testing.T) {
	s := testStoreAPI(t)
	srv := NewServer(s, nil, "test", "test.local")
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/routing/mode", strings.NewReader(body))
		w := httptest.NewRecorder()
		srv.routingMode(w, req)
		return w
	}
	w := post(`{"mode":"ru-direct","always":{"proxy_domains":["telegram.com"]}}`)
	if w.Code != 200 {
		t.Fatalf("valid request: %d (body=%s)", w.Code, w.Body.String())
	}
	if got := s.RoutingMode(); got != "ru-direct" {
		t.Fatalf("Mode не применён: %q", got)
	}
}

// A-30: RegisterDevice с недопустимым HWID возвращает ошибку (fail-closed
// проверяется в handler). Прежде handler блокировал только derr==nil&&!allowed.
func TestRegisterDeviceRejectsInvalidHWID(t *testing.T) {
	s := testStoreAPI(t)
	if err := s.UpsertClient(store.Client{Email: "u@x.com", UUID: "uuid", SubID: "sub", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// слишком длинный HWID
	if _, _, err := s.RegisterDevice("u@x.com", strings.Repeat("a", 200), "m", "ios"); err == nil {
		t.Fatal("слишком длинный HWID принят (должна быть ошибка)")
	}
	// недопустимые символы
	if _, _, err := s.RegisterDevice("u@x.com", "bad;hwid", "m", "ios"); err == nil {
		t.Fatal("HWID с недопустимыми символами принят")
	}
	// пустой HWID — legacy, не ошибка (не ограничивает)
	if allowed, _, err := s.RegisterDevice("u@x.com", "", "m", "ios"); err != nil || !allowed {
		t.Fatalf("пустой HWID legacy: allowed=%v err=%v", allowed, err)
	}
	// валидный HWID регистрируется
	if allowed, isNew, err := s.RegisterDevice("u@x.com", "abc-123.DE", "model", "ios"); err != nil || !allowed || !isNew {
		t.Fatalf("валидный HWID: allowed=%v isNew=%v err=%v", allowed, isNew, err)
	}
}

// A-31: reapplyInheritingNodes не паникает на пустом/нетуннельном сторе и
// логирует ошибку чтения БД. Основной инвариант: вызов безопасен без SSH/xray.
func TestReapplyInheritingNodesNoPanic(t *testing.T) {
	s := testStoreAPI(t)
	srv := NewServer(s, nil, "test", "test.local")
	// нет нод — цикл пуст, без паники
	srv.reapplyInheritingNodes()
	// нода без туннеля (tunnel="") — пропускает reapplyNodeTunnel, идёт в
	// reapplyAWGCascade (no-op без каскада)
	if err := s.UpsertNode(store.Node{ID: "n1", Country: "DE", Host: "1.2.3.4", Enabled: true, Health: "alive"}); err != nil {
		t.Fatal(err)
	}
	srv.reapplyInheritingNodes()
}
