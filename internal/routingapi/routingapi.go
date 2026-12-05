// Package routingapi — домен «маршрутизация по умолчанию» и справочник стран
// (этап 1.4). Зависит только от *store.Store; страницы/маршруты остались в api.
package routingapi

import (
	"encoding/json"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/antifilter"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики домена.
type API struct {
	Store *store.Store

	// af/ctrl/domain — accessor'ы: значения меняются в рантайме
	// (SetAntifilterManager, SetController, конфиг), поэтому передаём функции.
	af     func() *antifilter.Manager
	ctrl   func() *balancer.Controller
	domain func() string
}

// New — конструктор для хендлеров, которым нужен только Store.
func New(st *store.Store) *API { return &API{Store: st} }

// NewDeps — конструктор с полным набором зависимостей домена.
func NewDeps(d Deps) *API {
	return &API{Store: d.Store, af: d.AF, ctrl: d.Ctrl, domain: d.Domain}
}

// Deps — зависимости домена (nil-функции допустимы: хендлер сам решает).
type Deps struct {
	Store  *store.Store
	AF     func() *antifilter.Manager
	Ctrl   func() *balancer.Controller
	Domain func() string
}

func (a *API) afMgr() *antifilter.Manager {
	if a.af == nil {
		return nil
	}
	return a.af()
}

func (a *API) ctrlC() *balancer.Controller {
	if a.ctrl == nil {
		return nil
	}
	return a.ctrl()
}

func (a *API) domainName() string {
	if a.domain == nil {
		return ""
	}
	return a.domain()
}

type countryEntry struct {
	Code string `json:"code"`
	RU   string `json:"ru"`
	EN   string `json:"en"`
}

var countryList = []countryEntry{
	{"NL", "Нидерланды", "Netherlands"},
	{"DE", "Германия", "Germany"},
	{"US", "США", "United States"},
	{"GB", "Великобритания", "United Kingdom"},
	{"FR", "Франция", "France"},
	{"FI", "Финляндия", "Finland"},
	{"SE", "Швеция", "Sweden"},
	{"NO", "Норвегия", "Norway"},
	{"DK", "Дания", "Denmark"},
	{"PL", "Польша", "Poland"},
	{"CZ", "Чехия", "Czechia"},
	{"AT", "Австрия", "Austria"},
	{"CH", "Швейцария", "Switzerland"},
	{"IT", "Италия", "Italy"},
	{"ES", "Испания", "Spain"},
	{"PT", "Португалия", "Portugal"},
	{"IE", "Ирландия", "Ireland"},
	{"BE", "Бельгия", "Belgium"},
	{"LU", "Люксембург", "Luxembourg"},
	{"IS", "Исландия", "Iceland"},
	{"EE", "Эстония", "Estonia"},
	{"LV", "Латвия", "Latvia"},
	{"LT", "Литва", "Lithuania"},
	{"UA", "Украина", "Ukraine"},
	{"MD", "Молдова", "Moldova"},
	{"RO", "Румыния", "Romania"},
	{"BG", "Болгария", "Bulgaria"},
	{"HU", "Венгрия", "Hungary"},
	{"SK", "Словакия", "Slovakia"},
	{"SI", "Словения", "Slovenia"},
	{"HR", "Хорватия", "Croatia"},
	{"RS", "Сербия", "Serbia"},
	{"GR", "Греция", "Greece"},
	{"TR", "Турция", "Turkey"},
	{"CY", "Кипр", "Cyprus"},
	{"GE", "Грузия", "Georgia"},
	{"AM", "Армения", "Armenia"},
	{"AZ", "Азербайджан", "Azerbaijan"},
	{"KZ", "Казахстан", "Kazakhstan"},
	{"UZ", "Узбекистан", "Uzbekistan"},
	{"KG", "Кыргызстан", "Kyrgyzstan"},
	{"RU", "Россия", "Russia"},
	{"BY", "Беларусь", "Belarus"},
	{"AE", "ОАЭ", "United Arab Emirates"},
	{"IL", "Израиль", "Israel"},
	{"SG", "Сингапур", "Singapore"},
	{"JP", "Япония", "Japan"},
	{"KR", "Южная Корея", "South Korea"},
	{"HK", "Гонконг", "Hong Kong"},
	{"TW", "Тайвань", "Taiwan"},
	{"IN", "Индия", "India"},
	{"TH", "Таиланд", "Thailand"},
	{"VN", "Вьетнам", "Vietnam"},
	{"MY", "Малайзия", "Malaysia"},
	{"ID", "Индонезия", "Indonesia"},
	{"PH", "Филиппины", "Philippines"},
	{"AU", "Австралия", "Australia"},
	{"NZ", "Новая Зеландия", "New Zealand"},
	{"CA", "Канада", "Canada"},
	{"MX", "Мексика", "Mexico"},
	{"BR", "Бразилия", "Brazil"},
	{"AR", "Аргентина", "Argentina"},
	{"CL", "Чили", "Chile"},
	{"CO", "Колумбия", "Colombia"},
	{"ZA", "ЮАР", "South Africa"},
	{"EG", "Египет", "Egypt"},
	{"MA", "Марокко", "Morocco"},
	{"NG", "Нигерия", "Nigeria"},
	{"KE", "Кения", "Kenya"},
	{"SA", "Саудовская Аравия", "Saudi Arabia"},
	{"QA", "Катар", "Qatar"},
	{"BH", "Бахрейн", "Bahrain"},
	{"OM", "Оман", "Oman"},
	{"JO", "Иордания", "Jordan"},
	{"PK", "Пакистан", "Pakistan"},
	{"BD", "Бангладеш", "Bangladesh"},
	{"LK", "Шри-Ланка", "Sri Lanka"},
	{"NP", "Непал", "Nepal"},
	{"MN", "Монголия", "Mongolia"},
	{"CN", "Китай", "China"},
	{"MO", "Макао", "Macao"},
}

func (a *API) DefaultRouting(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var dr store.DefaultRouting
		if err := json.NewDecoder(r.Body).Decode(&dr); err != nil {
			http.Error(w, err.Error(), 400); return
		}
		// A-29: нормализация — TrimSpace + drop пустых токенов. Прежде
		// `direct_sites:[""]` сохранялось и порождало malformed-правила
		// (Clash `DOMAIN-SUFFIX,,DIRECT`, Happ DirectSites:[""]). Пустые
		// элементы не отбрасывались генераторами — фильтруем на границе.
		dr.DirectSites = routing.NormalizeTokenList(dr.DirectSites)
		dr.ProxySites = routing.NormalizeTokenList(dr.ProxySites)
		dr.BlockSites = routing.NormalizeTokenList(dr.BlockSites)
		dr.DirectIP = routing.NormalizeTokenList(dr.DirectIP)
		dr.ProxyIP = routing.NormalizeTokenList(dr.ProxyIP)
		dr.BlockIP = routing.NormalizeTokenList(dr.BlockIP)
		if err := a.Store.SetDefaultRouting(dr); err != nil {
			http.Error(w, err.Error(), 500); return
		}
		a.Store.AddEvent("routing", "ok", "дефолт-маршрутизация обновлена админом", "{}")
		httpx.WriteJSON(w, map[string]any{"ok": true, "routing": dr})
		return
	}
	httpx.WriteJSON(w, a.Store.DefaultRouting())
}

func (a *API) ResetDefaultRouting(w http.ResponseWriter, r *http.Request) {
	dr := store.BuiltinDefaultRouting()
	if err := a.Store.SetDefaultRouting(dr); err != nil {
		http.Error(w, err.Error(), 500); return
	}
	a.Store.AddEvent("routing", "ok", "дефолт-маршрутизация сброшена к встроенной", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "routing": dr})
}

func (a *API) Countries(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, countryList)
}
