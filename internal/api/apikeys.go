package api

// apikeys.go — scoped read-only API-ключи (задача 1.3.0).
// Формат ключа: xk_<id>_<secret>. В БД хранится только sha256(секрета) и
// префикс xk_<id> для поиска; секрет показывается ОДИН раз при создании.
// Middleware apiKeyAuth: Bearer xk_... → валидация + scope; без Bearer —
// проваливается в cookie-сессию (au.Require). Управление ключами — только
// через админ-сессию: Bearer на /api/apikeys запрещён (403).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/kambarro/xkit-panel/internal/apikeys"
)

// apiKeyPrefix — маркер API-ключа в Authorization: Bearer.
// Фактические примитивы (префикс, имя, лимитер, проверка секрета) живут в
// internal/apikeys (этап 1.4); здесь alias'ы, чтобы не менять вызовы.
const apiKeyPrefix = apikeys.Prefix

// apiKeyNameRe — имя ключа: буквы/цифры/пробел/-_., длиной 1..64.
var apiKeyNameRe = apikeys.NameRe

// apiKeyCtxKey — контекст с распознанным API-ключом (для будущих обработчиков:
// отличить Bearer-запрос от cookie-сессии, без секрета).
type apiKeyCtxKey struct{}

// apiKeyPrincipal — кто стучится через Bearer (без секрета).
type apiKeyPrincipal struct {
	ID    int64
	Name  string
	Scope string
}

// ---- rate-limit неудачных попыток (per-IP) ----
// Реализация — internal/apikeys.Limiter; здесь только ленивое владение на Server.

// apiKeyLimiter — один на Server (инициализируется лениво).
// R-14: sync.Once делает инициализацию потокобезопасной. Раньше проверка
// `if s.apiKeyFails == nil` без мьютекса гоняла указатель между конкурентными
// HTTP-хендлерами (DATA RACE под -race). Once.Do гарантирует единственное
// создание и happens-before видимость указателя для всех вызывающих.
func (s *Server) apiKeyLimiter() *apikeys.Limiter {
	s.apiKeyFailsOnce.Do(func() {
		if s.apiKeyFails == nil {
			s.apiKeyFails = apikeys.NewLimiter()
		}
	})
	return s.apiKeyFails
}

// ---- валидация Bearer-ключа ----

// apiKeyRow — строка api_keys (без секрета).
type apiKeyRow struct {
	ID         int64
	Name       string
	KeyPrefix  string
	KeyHash    string
	Scope      string
	CreatedAt  int64
	LastUsedAt int64
	RevokedAt  int64
	CreatedBy  string
}

// lookupAPIKey — найти активный (не отозванный) ключ по префиксу.
func (s *Server) lookupAPIKey(prefix string) (*apiKeyRow, bool) {
	var r apiKeyRow
	err := s.store.DB().QueryRow(
		`SELECT id,name,key_prefix,key_hash,scope,created_at,
		        COALESCE(last_used_at,0),COALESCE(revoked_at,0),created_by
		 FROM api_keys WHERE key_prefix=? AND revoked_at IS NULL`, prefix,
	).Scan(&r.ID, &r.Name, &r.KeyPrefix, &r.KeyHash, &r.Scope, &r.CreatedAt,
		&r.LastUsedAt, &r.RevokedAt, &r.CreatedBy)
	if err != nil {
		return nil, false
	}
	return &r, true
}

// verifyAPIKeySecret — constant-time сверка sha256(секрета) с хешем из БД.
// Реализация — internal/apikeys.VerifySecret (этап 1.4).
func verifyAPIKeySecret(secret, wantHex string) bool {
	return apikeys.VerifySecret(secret, wantHex)
}

// parseBearer — достать токен из "Bearer xk_...". isAPIKey=false если заголовка
// нет или это не API-ключ (тогда проваливаемся в cookie-сессию).
func parseBearer(r *http.Request) (token string, isAPIKey bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", false
	}
	if !strings.HasPrefix(h, "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	if !strings.HasPrefix(tok, apiKeyPrefix) {
		return "", false // чужой Bearer — пусть cookie-сессия разберётся
	}
	return tok, true
}

// APIKeyAuth — middleware: Bearer xk_... → валидация + scope-проверка;
// нет Bearer → cookie-сессия (cookieProtected). inner = chi-роутер (без cookie).
// УРОК: Bearer на /api/apikeys запрещён (403) — управление ключами только через
// админ-сессию, чтобы полный API-ключ не плодил сам себя.
func (s *Server) APIKeyAuth(cookieProtected, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, isAPI := parseBearer(r)
		if !isAPI {
			cookieProtected.ServeHTTP(w, r)
			return
		}
		// разбор xk_<id>_<secret>: SplitN(3) — секрет может содержать '_' (base64url).
		parts := strings.SplitN(tok, "_", 3)
		if len(parts) != 3 || parts[0] != "xk" || parts[1] == "" || parts[2] == "" {
			s.apiKeyFail(w, r, "")
			return
		}
		prefix := "xk_" + parts[1]
		row, ok := s.lookupAPIKey(prefix)
		var name string
		if ok {
			name = row.Name
		}
		if !ok || !verifyAPIKeySecret(parts[2], row.KeyHash) {
			s.apiKeyFail(w, r, name)
			return
		}
		// ключ валиден. Управление ключами — только через админ-сессию:
		// R-03: проверяем КАНОНИЧЕСКИЙ путь (со снятым секретным префиксом),
		// иначе под /<secret>/api/apikeys префиксованный путь не матчит
		// "/api/apikeys" и Bearer-ключ получает доступ к управлению. При
		// деплое без префикса apiPrefix="" → canon = исходный путь (не ломаем).
		canon := r.URL.Path
		if s.apiPrefix != "" {
			canon = strings.TrimPrefix(canon, s.apiPrefix)
		}
		if strings.HasPrefix(canon, "/api/apikeys") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"api_keys_management_requires_admin_session"}`)
			return
		}
		// scope=read → только GET/HEAD.
		if row.Scope == "read" && r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.store.AddEvent("api_key_denied", "warn",
				"read-only API key blocked mutation",
				fmt.Sprintf(`{"key_id":%d,"name":%q,"method":%q,"path":%q}`,
					row.ID, row.Name, r.Method, r.URL.Path))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"read_only_key"}`)
			return
		}
		// last_used_at + аудит. UPDATE ... WHERE revoked_at IS NULL —
		// если ключ отозвали между проверкой и записью, last_used не обновится
		// (revoke побеждает гонку: ключ не «оживёт»).
		now := time.Now().Unix()
		if _, err := s.store.DB().Exec(
			`UPDATE api_keys SET last_used_at=? WHERE id=? AND revoked_at IS NULL`,
			now, row.ID); err == nil {
			s.store.AddEvent("api_key_used", "info",
				"API key used",
				fmt.Sprintf(`{"key_id":%d,"name":%q,"scope":%q,"method":%q,"path":%q}`,
					row.ID, row.Name, row.Scope, r.Method, r.URL.Path))
		}
		ctx := context.WithValue(r.Context(), apiKeyCtxKey{},
			&apiKeyPrincipal{ID: row.ID, Name: row.Name, Scope: row.Scope})
		inner.ServeHTTP(w, r.WithContext(ctx))
	})
}

// apiKeyFail — фиксируем неудачу (rate-limit per-IP), отвечаем 401.
func (s *Server) apiKeyFail(w http.ResponseWriter, r *http.Request, name string) {
	ip := clientIPOf(r)
	ok, wait := s.apiKeyLimiter().Allow(ip)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"error":"rate_limited"}`)
		return
	}
	// аудит неудачи: БЕЗ секрета, только факт + имя (если распознали префикс).
	meta := fmt.Sprintf(`{"ip":%q,"name":%q}`, ip, name)
	s.store.AddEvent("api_key_fail", "warn", "failed API key auth", meta)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprint(w, `{"error":"invalid_api_key"}`)
}

// clientIPOf — IP клиента для лимитера (аналог clientIP из cmd/panel, вынесен
// в internal/api чтобы middleware не зависел от пакета main).
func clientIPOf(r *http.Request) string {
	if rip := strings.TrimSpace(r.Header.Get("X-Real-IP")); rip != "" {
		if net.ParseIP(rip) != nil {
			return rip
		}
	}
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	return host
}

// ---- обработчики управления ключами (только админ-сессия) ----

// listAPIKeys — GET /api/apikeys: список без секретов и хешей.
func (s *Server) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB().Query(
		`SELECT id,name,key_prefix,scope,created_at,
		        COALESCE(last_used_at,0),COALESCE(revoked_at,0),created_by
		 FROM api_keys ORDER BY created_at DESC`)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, prefix, scope, createdBy string
		var created, lastUsed, revoked int64
		if err := rows.Scan(&id, &name, &prefix, &scope, &created, &lastUsed, &revoked, &createdBy); err != nil {
			http.Error(w, "scan error", http.StatusInternalServerError)
			return
		}
		out = append(out, map[string]any{
			"id":           id,
			"name":         name,
			"key_prefix":   prefix,
			"scope":        scope,
			"created_at":   created,
			"last_used_at": lastUsed,
			"revoked_at":   revoked,
			"created_by":   createdBy,
		})
	}
	writeJSON(w, out)
}

// createAPIKey — POST /api/apikeys {name, scope} → секрет ОДИН раз.
func (s *Server) createAPIKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !apiKeyNameRe.MatchString(body.Name) {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, `{"error":"bad_name"}`, http.StatusBadRequest)
		return
	}
	body.Scope = strings.TrimSpace(strings.ToLower(body.Scope))
	if body.Scope != "read" && body.Scope != "full" {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, `{"error":"bad_scope"}`, http.StatusBadRequest)
		return
	}
	createdBy := s.auth.User(r)
	if createdBy == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// секрет: 32 случайных байта → base64url (~43 символа, без padding).
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		http.Error(w, "rng unavailable", http.StatusInternalServerError)
		return
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	// вставляем с placeholder-префиксом/хешем, берём id, затем обновляем.
	res, err := s.store.DB().Exec(
		`INSERT INTO api_keys(name,key_prefix,key_hash,scope,created_by) VALUES(?,?,?,?,?)`,
		body.Name, "xk_pending", "pending", body.Scope, createdBy)
	if err != nil {
		http.Error(w, "db insert error", http.StatusInternalServerError)
		return
	}
	id, _ := res.LastInsertId()
	prefix := fmt.Sprintf("xk_%d", id)
	sum := sha256.Sum256([]byte(secret))
	hashHex := hex.EncodeToString(sum[:])
	if _, err := s.store.DB().Exec(
		`UPDATE api_keys SET key_prefix=?, key_hash=? WHERE id=?`,
		prefix, hashHex, id); err != nil {
		http.Error(w, "db update error", http.StatusInternalServerError)
		return
	}
	fullKey := fmt.Sprintf("xk_%d_%s", id, secret)
	s.store.AddEvent("api_key_created", "info",
		"API key created",
		fmt.Sprintf(`{"key_id":%d,"name":%q,"scope":%q,"created_by":%q}`,
			id, body.Name, body.Scope, createdBy))
	w.Header().Set("Content-Type", "application/json")
	// секрет возвращается ОДИН раз — фронт показывает его и не хранит.
	json.NewEncoder(w).Encode(map[string]any{
		"id":     id,
		"name":   body.Name,
		"scope":  body.Scope,
		"key":    fullKey,
		"prefix": prefix,
	})
}

// revokeAPIKey — DELETE /api/apikeys/{id}: отзыв (revoked_at = now).
func (s *Server) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, `{"error":"bad_id"}`, http.StatusBadRequest)
		return
	}
	now := time.Now().Unix()
	res, err := s.store.DB().Exec(
		`UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL`,
		now, id)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// уже отозван или не найден — 404 чтобы UI не показывал ложный успех
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, `{"error":"not_found_or_revoked"}`, http.StatusNotFound)
		return
	}
	// имя для аудита (без секрета)
	var name string
	s.store.DB().QueryRow(`SELECT name FROM api_keys WHERE id=?`, id).Scan(&name)
	s.store.AddEvent("api_key_revoked", "warn",
		"API key revoked",
		fmt.Sprintf(`{"key_id":%d,"name":%q,"revoked_by":%q}`,
			id, name, s.auth.User(r)))
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"ok":true}`)
}
