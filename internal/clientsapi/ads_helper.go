package clientsapi

// ads_helper.go — общая хвостовая логика смены пресета ads-block (админ +
// публичный путь) и Content-Type guard публичного POST. Cooldown реализован
// атомарным SQL CAS (Store.SetAdsBlockCAS + миграция 045 ads_changed_at), не
// in-memory: clientsAPI() выделяет свежий API на каждый вызов.

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
)

// Пресет уже записан; результат подтверждает только применение правил мастера.
func (a *API) recordAdsBlockChange(ctx context.Context, email string, level int, via string) bool {
	a.Store.AddEvent("ads_block", "ok", fmt.Sprintf("%s: реклама preset=%d (%s)", email, level, via), "{}")
	ctrl := a.ctrlC()
	if ctrl == nil {
		return false
	}
	applied, err := ctrl.SyncAdsBlockChecked(ctx, email, level)
	if err != nil {
		a.Store.AddEvent("routing", "error", err.Error(), "{}")
		log.Printf("ads_block: sync: %v", err)
		return false
	}
	return applied
}

// requireJSONContentType — отклоняет cross-origin simple POST (form-encoded /
// text/plain), которые обходят CORS-preflight. application/json обязателен:
// браузер не сможет отправить его кросс-доменно без разрешённого preflight
// (которого у публичного API нет). Суффикс ;charset=… допустим.
func requireJSONContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	return ct == "application/json"
}
