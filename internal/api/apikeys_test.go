package api

// apikeys_test.go — тесты scoped API-ключей (задача 1.3.0).
// Покрытие: read-ключ → 403 на POST/PUT/DELETE, GET — ок; full-ключ → мутации ок;
// отозванный → 401; секрет не логируется/не возвращается в list; revoke работает;
// гонка использования + revoke (revoke побеждает, ключ не «оживёт»).

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/store"
)

// newAPITestServer — поднимает Server с реальной SQLite и залогиненным админом.
// Возвращает сервер + cookie-функцию для запросов от имени админ-сессии.
func newAPITestServer(t *testing.T) (*Server, func(*http.Request)) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "apikeys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	au := auth.New(st)
	if _, err := au.EnsureAdmin("admin", "pass12345"); err != nil {
		t.Fatal(err)
	}
	if err := au.ChangePassword("admin", "pass12345"); err != nil {
		t.Fatal(err) // снять must_change чтобы Require пропускал
	}
	srv := NewServer(st, nil, "test", "example.com")
	srv.SetAuth(au)
	// админ-сессия через Login (ставит cookie)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/login", strings.NewReader("username=admin&password=pass12345"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !au.Login(rec, req, "admin", "pass12345") {
		t.Fatal("login failed")
	}
	cookies := rec.Result().Cookies()
	withAdmin := func(r *http.Request) {
		for _, c := range cookies {
			r.AddCookie(c)
		}
	}
	return srv, withAdmin
}

// serveAdmin — прогон через chi-роутер с admin-cookie (без Bearer).
func serveAdmin(t *testing.T, srv *Server, method, path, body string, withAdmin func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	inner := srv.Router()
	rec := httptest.NewRecorder()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if withAdmin != nil {
		withAdmin(req)
	}
	inner.ServeHTTP(rec, req)
	return rec
}

// createKeyNamed — создаёт ключ с заданным name/scope.
func createKeyNamed(t *testing.T, srv *Server, withAdmin func(*http.Request), name, scope string) string {
	t.Helper()
	body := `{"name":"` + name + `","scope":"` + scope + `"}`
	rec := serveAdmin(t, srv, "POST", "/api/apikeys", body, withAdmin)
	if rec.Code != 200 {
		t.Fatalf("createKeyNamed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Key string `json:"key"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	return resp.Key
}

// revokeKeyByID — отзыв через chi (DELETE /api/apikeys/{id}).
func revokeKeyByID(t *testing.T, srv *Server, withAdmin func(*http.Request), id string) int {
	t.Helper()
	rec := serveAdmin(t, srv, "DELETE", "/api/apikeys/"+id, "", withAdmin)
	return rec.Code
}

// serveWithKey — прогоняет запрос через полный middleware (APIKeyAuth + chi).
func serveWithKey(t *testing.T, srv *Server, method, path string, bearer string, withAdmin func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	inner := srv.Router()
	h := srv.APIKeyAuth(inner, inner)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if withAdmin != nil {
		withAdmin(req)
	}
	h.ServeHTTP(rec, req)
	return rec
}

// --- тесты ---

// TestAPIKeyReadCannotMutate: read-ключ → GET 200, POST/PUT/DELETE 403.
func TestAPIKeyReadCannotMutate(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "ro", "read")

	// GET через middleware — должен пройти (chi найдёт /api/health → 200)
	rec := serveWithKey(t, srv, "GET", "/api/health", key, nil)
	if rec.Code == 403 || rec.Code == 401 {
		t.Errorf("read GET /api/health: code=%d, want not 401/403", rec.Code)
	}

	// POST на любой API-роут — read-ключ запрещает мутацию ДО chi (403).
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		rec := serveWithKey(t, srv, m, "/api/clients", key, nil)
		if rec.Code != http.StatusForbidden {
			t.Errorf("read key %s /api/clients: code=%d, want 403", m, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "read_only_key") {
			t.Errorf("read key %s: body=%s, want read_only_key", m, rec.Body.String())
		}
	}
}

// TestAPIKeyFullCanMutate: full-ключ пропускает POST (доходит до chi-обработчика).
func TestAPIKeyFullCanMutate(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "rw", "full")

	// POST /api/health не зарегистрирован как POST → chi вернёт 405 (не 403).
	// Это доказывает: full-ключ НЕ заблокирован middleware (дошёл до chi).
	rec := serveWithKey(t, srv, "POST", "/api/balancer/settings", key, nil)
	if rec.Code == http.StatusForbidden {
		t.Errorf("full key POST: blocked by middleware (403) — не должен")
	}
	// GET через full — тоже работает
	rec = serveWithKey(t, srv, "GET", "/api/health", key, nil)
	if rec.Code == 403 || rec.Code == 401 {
		t.Errorf("full GET /api/health: code=%d", rec.Code)
	}
}

// TestAPIKeyRevokedReturns401: после revoke — 401.
func TestAPIKeyRevokedReturns401(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "torevoke", "read")

	// до отзыва — работает
	rec := serveWithKey(t, srv, "GET", "/api/health", key, nil)
	if rec.Code == 401 {
		t.Errorf("before revoke: 401 — не должен")
	}

	// отзыв через админ-сессию (DELETE /api/apikeys/{id})
	id := keyIDFromKey(key)
	if c := revokeKeyByID(t, srv, withAdmin, id); c != 200 {
		t.Fatalf("revoke: code=%d", c)
	}

	// после отзыва — 401
	rec = serveWithKey(t, srv, "GET", "/api/health", key, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("after revoke: code=%d, want 401", rec.Code)
	}
}

// TestAPIKeySecretNotInList: list не содержит секрет/хеш, только prefix.
func TestAPIKeySecretNotInList(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "secretcheck", "read")
	secret := strings.SplitN(key, "_", 3)[2] // xk_<id>_<secret>

	rec := serveAdmin(t, srv, "GET", "/api/apikeys", "", withAdmin)
	if rec.Code != 200 {
		t.Fatalf("list: code=%d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, secret) {
		t.Errorf("list содержит секрет! body=%s", body)
	}
	if strings.Contains(body, "key_hash") {
		t.Errorf("list содержит key_hash! body=%s", body)
	}
	// prefix должен быть
	if !strings.Contains(body, "key_prefix") {
		t.Errorf("list не содержит key_prefix")
	}
}

// TestAPIKeySecretNotInEvents: аудит не содержит секрет.
func TestAPIKeySecretNotInEvents(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "audit", "read")
	secret := strings.SplitN(key, "_", 3)[2]

	// используем ключ (GET) — эмитится api_key_used
	serveWithKey(t, srv, "GET", "/api/health", key, nil)

	events, err := srv.store.RecentEvents(500)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		meta, _ := json.Marshal(e)
		if strings.Contains(string(meta), secret) {
			t.Errorf("events содержат секрет! event=%s", meta)
		}
	}
}

// TestAPIKeyInvalidSecret401: чужой/битый ключ → 401.
func TestAPIKeyInvalidSecret401(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	createKeyNamed(t, srv, withAdmin, "real", "read")

	// правильный префикс, неправильный секрет
	rec := serveWithKey(t, srv, "GET", "/api/health", "xk_1_deadbeef", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("bad secret: code=%d, want 401", rec.Code)
	}
	// вообще мусор
	rec = serveWithKey(t, srv, "GET", "/api/health", "xk_garbage", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("garbage: code=%d, want 401", rec.Code)
	}
}

// TestAPIKeyManagementBlocksBearer: даже full-ключ не может управлять ключами.
func TestAPIKeyManagementBlocksBearer(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "mgr", "full")

	// GET /api/apikeys через Bearer → 403
	rec := serveWithKey(t, srv, "GET", "/api/apikeys", key, nil)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Bearer on /api/apikeys: code=%d, want 403", rec.Code)
	}
	// POST — тоже 403
	rec = serveWithKey(t, srv, "POST", "/api/apikeys", key, nil)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Bearer POST /api/apikeys: code=%d, want 403", rec.Code)
	}
}

// TestAPIKeyCreateReturnsSecretOnce: create возвращает ключ, list — нет.
func TestAPIKeyCreateReturnsSecretOnce(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	body := `{"name":"once","scope":"read"}`
	rec := serveAdmin(t, srv, "POST", "/api/apikeys", body, withAdmin)
	if rec.Code != 200 {
		t.Fatalf("create: code=%d", rec.Code)
	}
	var resp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &resp)
	key, ok := resp["key"].(string)
	if !ok || !strings.HasPrefix(key, "xk_") {
		t.Errorf("create не вернул ключ: %v", resp)
	}
}

// TestAPIKeyRevokeTwice404: повторный revoke → 404.
func TestAPIKeyRevokeTwice404(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "twice", "read")
	id := keyIDFromKey(key)

	if c := revokeKeyByID(t, srv, withAdmin, id); c != 200 {
		t.Errorf("first revoke: %d, want 200", c)
	}
	if c := revokeKeyByID(t, srv, withAdmin, id); c != http.StatusNotFound {
		t.Errorf("second revoke: %d, want 404", c)
	}
}

// TestAPIKeyUseRevokeRace: гонка — много параллельных использований + revoke.
// После revoke все новые запросы — 401; ни один запрос не «оживит» ключ.
func TestAPIKeyUseRevokeRace(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "race", "read")
	id := keyIDFromKey(key)

	var wg sync.WaitGroup
	var preRevokeOk int64
	var mu sync.Mutex
	var wg2 sync.WaitGroup
	var postRevokeLeaked int64

	// фаза 1: 20 параллельных GET, одновременно с ними — revoke (гонка).
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := serveWithKey(t, srv, "GET", "/api/health", key, nil)
			if rec.Code < 400 { // доступ предоставлен (ключ сработал)
				mu.Lock()
				preRevokeOk++
				mu.Unlock()
			}
		}()
	}

	// revoke concurrently с фазой 1 (гонка использования + отзыва).
	revokeKeyByID(t, srv, withAdmin, id)
	wg.Wait()
	// гарантия: ключ отозван ДО фазы 2.

	// фаза 2: после отзыва — ни один запрос не должен получить доступ.
	// 401 (invalid key) и 429 (rate-limit на неудачи) — оба = доступ запрещён.
	for i := 0; i < 50; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			rec := serveWithKey(t, srv, "GET", "/api/health", key, nil)
			if rec.Code < 400 { // доступ предоставлен = ключ «ожил»
				mu.Lock()
				postRevokeLeaked++
				mu.Unlock()
			}
		}()
	}
	wg2.Wait()

	if postRevokeLeaked > 0 {
		t.Errorf("после revoke %d запросов получили доступ — ключ «ожил»", postRevokeLeaked)
	}
	// preRevokeOk может быть > 0 (запросы успели до отзыва) — это нормально;
	// ключевая инварианта: после отзыва доступ не предоставляется.
	_ = preRevokeOk
}

// TestAPIKeyNoBearerFallsToCookie: без Bearer — обычный flow (cookie/401).
// Здесь без cookie → middleware отдаёт в inner (chi), но без au.Require в тесте
// chi просто отработает. Проверяем что middleware не падает.
func TestAPIKeyNoBearerFallsThrough(t *testing.T) {
	srv, _ := newAPITestServer(t)
	rec := serveWithKey(t, srv, "GET", "/api/health", "", nil)
	// без Bearer → inner (chi) → /api/health зарегистрирован → 200
	if rec.Code != 200 {
		t.Errorf("no bearer GET /api/health: code=%d, want 200", rec.Code)
	}
}

// TestAPIKeyBadScopeRejected: create с кривым scope → 400.
func TestAPIKeyBadScopeRejected(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	for _, sc := range []string{"admin", "", "WRITE"} {
		body := `{"name":"x","scope":"` + sc + `"}`
		rec := serveAdmin(t, srv, "POST", "/api/apikeys", body, withAdmin)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("scope=%q: code=%d, want 400", sc, rec.Code)
		}
	}
}

// --- helpers ---

// keyIDFromKey — достать id из "xk_<id>_<secret>".
func keyIDFromKey(key string) string {
	parts := strings.SplitN(key, "_", 3)
	if len(parts) != 3 {
		return "1"
	}
	return parts[1]
}

// TestAPIKeyHashNotPlaintext: в БД нет секрета в открытом виде, хеш ≠ секрет.
func TestAPIKeyHashNotPlaintext(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "hashtest", "read")
	secret := strings.SplitN(key, "_", 3)[2]

	var hash, prefix string
	srv.store.DB().QueryRow(`SELECT key_hash,key_prefix FROM api_keys WHERE name=?`, "hashtest").Scan(&hash, &prefix)
	if hash == secret {
		t.Error("key_hash == секрет (открытый текст в БД!)")
	}
	if len(hash) != 64 { // sha256 hex
		t.Errorf("key_hash len=%d, want 64", len(hash))
	}
	if prefix == secret {
		t.Error("prefix == секрет")
	}
}

// TestVerifyAPIKeySecretConstantTime: правильный секрет — true, битый — false.
func TestVerifyAPIKeySecretConstantTime(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "verify", "read")
	parts := strings.SplitN(key, "_", 3)
	id, secret := parts[1], parts[2]
	row, ok := srv.lookupAPIKey("xk_" + id)
	if !ok {
		t.Fatal("lookup failed")
	}
	if !verifyAPIKeySecret(secret, row.KeyHash) {
		t.Error("correct secret: false")
	}
	if verifyAPIKeySecret(secret+"x", row.KeyHash) {
		t.Error("tampered secret: true")
	}
}

// (вспомогательные отладочные функции удалены — все нужные выше)
