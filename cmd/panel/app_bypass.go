package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/appexclude"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

// applyAppPolicyHeaders is also used by the production subscription handler;
// disabled delivery and browser pages never overwrite client-local app settings.
func applyAppPolicyHeaders(w http.ResponseWriter, r *http.Request, policy appexclude.Config, wantsPage bool) {
	if wantsPage || !policy.Enabled {
		return
	}
	for key, values := range subscription.AppBypassHeaders(r, appexclude.Packages(policy), policy.HappProviderID) {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
}

// serveAndroidAppsList is intentionally read-only: it neither provisions peers
// nor consumes HWID slots. The random subID still authorizes a live client only.
func serveAndroidAppsList(w http.ResponseWriter, r *http.Request, st *store.Store, subID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !validSubID(subID) {
		decoyResponse(w, r)
		return
	}
	var enabled bool
	var expiry, quota, used int64
	err := st.DB().QueryRowContext(r.Context(), `SELECT enabled,expiry,quota_bytes,used_bytes FROM clients WHERE sub_id=?`, subID).Scan(&enabled, &expiry, &quota, &used)
	if err == sql.ErrNoRows || (err == nil && (!enabled || (expiry > 0 && expiry <= time.Now().Unix()) || (quota > 0 && used >= quota))) {
		decoyResponse(w, r)
		return
	}
	if err != nil {
		http.Error(w, "application policy unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg, err := st.GetExcludeApps()
	if err != nil {
		http.Error(w, "application policy unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="android-apps.txt"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		fmt.Fprint(w, strings.Join(appexclude.Packages(cfg), "\n")+"\n")
	}
}
