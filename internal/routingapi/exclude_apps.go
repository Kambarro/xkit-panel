package routingapi

// exclude_apps.go — HTTP-хендлеры списка Android bypass-приложений.
// GET/POST /api/routing/exclude-apps, POST /api/routing/exclude-apps/reset.
// Зависит только от *store.Store (как DefaultRouting). Маршруты и permission
// middleware подключает parent (internal/api) — здесь только логика домена.
//
// Контракт: bounded 64KiB body, DisallowUnknownFields, запрет trailing JSON;
// POST требует явно enabled (bool) и extra_packages (array); invalid → 400,
// oversize → 413, storage → 500, success → 200 flat-view (не nested, для фронта).
// Все ответы — Cache-Control: no-store (настройка редактируется, не кешируется).

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/kambarro/xkit-panel/internal/appexclude"
	"github.com/kambarro/xkit-panel/internal/httpx"
)

const excludeAppsMaxBody = 64 * 1024 // 64 KiB — bounded body для POST

// excludeAppsView — плоский (не nested) JSON-контракт для фронтенда.
// builtin_packages и packages всегда непустые массивы (builtin=30);
// extra_packages инициализируется []string{}, чтобы не было JSON null.
type excludeAppsView struct {
	Enabled         bool     `json:"enabled"`
	ExtraPackages   []string `json:"extra_packages"`
	HappProviderID  string   `json:"happ_provider_id"`
	BuiltinPackages []string `json:"builtin_packages"`
	Packages        []string `json:"packages"`
	MaxCSVBytes     int      `json:"max_csv_bytes"`
}

// buildExcludeAppsView собирает flat-view из Config (для GET и success-ответов).
func buildExcludeAppsView(cfg appexclude.Config) excludeAppsView {
	extras := cfg.ExtraPackages
	if extras == nil {
		extras = []string{}
	}
	builtin := appexclude.BuiltinPackages()
	pkgs := appexclude.Packages(cfg)
	if pkgs == nil {
		pkgs = []string{}
	}
	return excludeAppsView{
		Enabled:         cfg.Enabled,
		ExtraPackages:   extras,
		HappProviderID:  cfg.HappProviderID,
		BuiltinPackages: builtin,
		Packages:        pkgs,
		MaxCSVBytes:     appexclude.MaxCSVBytes,
	}
}

// ExcludeApps — GET/POST /api/routing/exclude-apps.
//
// GET → flat-view текущей сохранённой конфигурации (Default при отсутствии).
// POST {enabled, extra_packages, happ_provider_id?} → валидация+persist, 200 flat-view.
//
// Ошибки: 405 (не GET/POST), 413 (body > 64KiB), 400 (bad JSON / unknown field /
// trailing JSON / отсутствует или не тот тип enabled|extra_packages / невалидный
// контент или бюджет доставки), 500 (storage сбой), 200 (success).
func (a *API) ExcludeApps(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		a.excludeAppsGet(w, r)
	case http.MethodPost:
		a.excludeAppsPost(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *API) excludeAppsGet(w http.ResponseWriter, r *http.Request) {
	cfg, err := a.Store.GetExcludeApps()
	if err != nil {
		// fail closed при чтении: 500 без деталей SQL/пути (нормального пути
		// здесь быть не должно — сохранённый конфиг всегда валиден).
		http.Error(w, "exclude_apps: ошибка чтения конфигурации", http.StatusInternalServerError)
		return
	}
	httpx.WriteJSON(w, buildExcludeAppsView(cfg))
}

// excludeAppsRequest — промежуточная форма для строгого декода POST.
// *bool и json.RawMessage позволяют отличить «поле отсутствует» от «null/wrong type».
type excludeAppsRequest struct {
	Enabled        *bool           `json:"enabled"`          // обязательный bool
	ExtraPackages  json.RawMessage `json:"extra_packages"`   // обязательный array
	HappProviderID *string         `json:"happ_provider_id"` // optional string
}

func (a *API) excludeAppsPost(w http.ResponseWriter, r *http.Request) {
	// 1. bounded body: читаем не более maxBody+1 байт; лишнее → 413.
	limited := io.LimitReader(r.Body, excludeAppsMaxBody+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		http.Error(w, "чтение тела: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(data) > excludeAppsMaxBody {
		http.Error(w, "тело запроса превышает 64 KiB", http.StatusRequestEntityTooLarge)
		return
	}

	// 2. строгий декод: DisallowUnknownFields + запрет trailing JSON.
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var req excludeAppsRequest
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "невалидный JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	// второй Decode должен вернуть io.EOF — иначе есть trailing JSON.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		http.Error(w, "запрещён trailing JSON после основного объекта", http.StatusBadRequest)
		return
	}

	// 3. shape-валидация: enabled обязательный bool; extra_packages обязательный array.
	if req.Enabled == nil {
		http.Error(w, "поле enabled обязательно (bool)", http.StatusBadRequest)
		return
	}
	if len(req.ExtraPackages) == 0 {
		http.Error(w, "поле extra_packages обязательно (array)", http.StatusBadRequest)
		return
	}
	// null или не-array → первый байт не '['
	trimmed := strings.TrimSpace(string(req.ExtraPackages))
	if len(trimmed) == 0 || trimmed[0] != '[' {
		http.Error(w, "поле extra_packages должно быть массивом", http.StatusBadRequest)
		return
	}
	var extras []string
	if err := json.Unmarshal(req.ExtraPackages, &extras); err != nil {
		http.Error(w, "extra_packages: ожидается массив строк: "+err.Error(), http.StatusBadRequest)
		return
	}
	// happ_provider_id optional; если поле есть — должно быть строкой (*string гарантирует).

	cfg := appexclude.Config{
		Enabled:       *req.Enabled,
		ExtraPackages: extras,
	}
	if req.HappProviderID != nil {
		cfg.HappProviderID = *req.HappProviderID
	}

	// 4. persist (Normalize + запись); ValidationError (400) vs storage (500).
	//    500 — generic без SQL/пути, чтобы не утекали детали хранилища.
	if err := a.Store.SetExcludeApps(cfg); err != nil {
		var ve *appexclude.ValidationError
		if errors.As(err, &ve) {
			http.Error(w, err.Error(), http.StatusBadRequest) // безопасное validation-сообщение
			return
		}
		http.Error(w, "exclude_apps: ошибка хранилища", http.StatusInternalServerError)
		return
	}

	// 5. success: перечитываем сохранённое (нормализованное) и отдаём flat-view.
	//    read-back fail → 500 без success-ответа: persist прошёл, но подтвердить
	//    сохранённое состояние не вышло — fail closed, не подменяем нормализованным cfg.
	saved, err := a.Store.GetExcludeApps()
	if err != nil {
		http.Error(w, "exclude_apps: ошибка чтения сохранённой конфигурации", http.StatusInternalServerError)
		return
	}
	a.Store.AddEvent("routing", "ok", "список exclude-apps обновлён админом", "{}")
	httpx.WriteJSON(w, buildExcludeAppsView(saved))
}

// ResetExcludeApps — POST /api/routing/exclude-apps/reset.
// Сбрасывает конфигурацию к Default (Enabled=false, extras пусты, provider id
// пуст) и отдаёт flat-view Default. Только POST; иначе 405.
func (a *API) ResetExcludeApps(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	def := appexclude.Default()
	if err := a.Store.SetExcludeApps(def); err != nil {
		// Default() тривиально валиден; ошибка здесь — только storage → 500 generic.
		http.Error(w, "exclude_apps: ошибка хранилища", http.StatusInternalServerError)
		return
	}
	a.Store.AddEvent("routing", "ok", "список exclude-apps сброшен к умолчанию", "{}")
	httpx.WriteJSON(w, buildExcludeAppsView(def))
}
