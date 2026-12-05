package api

// reaudit_r03_r14_test.go — RED-тесты для подтверждённых дефектов R-03 и R-14.
// Пишутся ПЕРВЫМИ (TDD): на текущем коде должны быть красными, после фикса —
// зелёными. Не зависит от внешней сети/секретов; только httptest + temp SQLite.

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TestR03PrefixedKeyManagementRejected (R-03, High):
// Bearer-ключ со scope=full не должен управлять ключами даже когда API
// смонтировано под реальным секретным префиксом (как в cmd/panel/main.go:
// inner := http.StripPrefix(prefix, apiHandler); mux.Handle(prefix+"/api/",
//   srv.APIKeyAuth(au.Require(loginPath, inner), inner))).
// Баг: APIKeyAuth проверял strings.HasPrefix(r.URL.Path, "/api/apikeys") по
// ПРЕФИКСОВАННОМУ пути ("/hidden/api/apikeys") → HasPrefix("/api/apikeys") =
// false → защита не срабатывала → GET/DELETE возвращали 200.
// Фикс: проверка по КАНОНИЧЕСКОМУ (со снятым префиксом) пути.
// Условие теста: запрос идёт с Bearer xk_... (не админ-сессия), под префиксом
// /hidden, на /hidden/api/apikeys (GET list) и /hidden/api/apikeys/{id}
// (DELETE revoke). Ожидаем 403 в обоих случаях.
func TestR03PrefixedKeyManagementRejected(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	// full-ключ: иначе read-scope отрезал бы мутацию раньше и скрыл бы R-03.
	key := createKeyNamed(t, srv, withAdmin, "r03-full", "full")

	// Имитируем монтаж из cmd/panel/main.go: StripPrefix("/hidden", Router())
	// под APIKeyAuth. Bearer проходит через APIKeyAuth и видит ПРЕФИКСОВАННЫЙ
	// путь /hidden/api/apikeys — именно тут защита должна сработать.
	// R-03: Server должен знать префикс, чтобы снять его перед проверкой.
	srv.SetAPIPrefix("/hidden")
	inner := http.StripPrefix("/hidden", srv.Router())
	handler := srv.APIKeyAuth(srv.auth.Require("/hidden/login", inner), inner)

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		path := "/hidden/api/apikeys"
		if method == http.MethodDelete {
			path += "/" + keyIDFromKey(key)
		}
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("R-03: Bearer %s на префиксованном /hidden/api/apikeys: status=%d, want 403 (управление ключами только через админ-сессию)", method, w.Code)
		}
	}
}

// TestR14LazyLimiterConcurrency (R-14, Medium):
// apiKeyLimiter() лениво инициализирует s.apiKeyFails без sync.Once/мьютекса.
// Конкурентные HTTP-хендлеры гоняют указатель → DATA RACE под -race.
// Воспроизведение: NewServer (apiKeyFails==nil) + 32 горутины вызывают
// apiKeyLimiter().allow() одновременно; повторяется 10 попыток (стабильный
// детектор). Должно быть зелёным после ввода sync.Once.
func TestR14LazyLimiterConcurrency(t *testing.T) {
	for attempt := 0; attempt < 10; attempt++ {
		s := NewServer(testStoreAPI(t), nil, "test", "test.local")
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				s.apiKeyLimiter().Allow("127.0.0.1")
			}()
		}
		close(start)
		wg.Wait()
	}
}
