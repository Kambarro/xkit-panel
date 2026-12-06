package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/appexclude"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestAppBypassHeadersFollowSavedPolicy(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "policy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := httptest.NewRequest("GET", "https://example.invalid/s/abc", nil)
	r.Header.Set("User-Agent", "INCY/1.0/android")
	for _, enabled := range []bool{false, true, false} {
		if err := st.SetExcludeApps(appexclude.Config{Enabled: enabled, ExtraPackages: []string{"com.example.Custom"}}); err != nil {
			t.Fatal(err)
		}
		cfg, err := st.GetExcludeApps()
		if err != nil {
			t.Fatal(err)
		}
		for _, page := range []bool{false, true} {
			w := httptest.NewRecorder()
			applyAppPolicyHeaders(w, r, cfg, page)
			if !enabled || page {
				if len(w.Header()) != 0 {
					t.Fatalf("disabled/page must not override local settings: %v", w.Header())
				}
				continue
			}
			if got := w.Header().Get("Per-App-Proxy-List"); got != strings.Join(appexclude.Packages(cfg), ",") || !strings.Contains(got, "com.example.Custom") {
				t.Fatalf("headers differ from persisted canonical list: %v", w.Header())
			}
		}
	}
}

func TestAndroidAppsListUsesAuthenticatedCanonicalPolicy(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "apps.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const subID = "0123456789abcdef"
	if err := st.UpsertClient(store.Client{Email: "apps@example.invalid", UUID: "2ab4b43a-268d-4c64-8bee-3019b8cff081", SubID: subID, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// The public export is read-only and available for manual setup even when
	// automatic delivery is off. No local paths, IPs, credentials or URLs in it.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://example.invalid/s/"+subID+"?format=android-apps", nil)
	serveAndroidAppsList(w, r, st, subID)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ru.sberbankmobile\n") || !strings.Contains(w.Body.String(), "ru.rostel\n") {
		t.Fatalf("valid export failed: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("unsafe export headers: %v", w.Header())
	}
	for _, tc := range []struct{ name, update string }{
		{"disabled", `UPDATE clients SET enabled=0`},
		{"expired", `UPDATE clients SET enabled=1,expiry=1`},
		{"exhausted", `UPDATE clients SET enabled=1,expiry=0,quota_bytes=1,used_bytes=1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := st.DB().Exec(tc.update); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			serveAndroidAppsList(w, r, st, subID)
			if strings.Contains(w.Body.String(), "ru.sberbankmobile") {
				t.Fatalf("ineligible subID leaked list: %s", w.Body.String())
			}
		})
	}
	if _, err := st.DB().Exec(`UPDATE clients SET enabled=1,expiry=?,quota_bytes=0,used_bytes=0`, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"unknown", "ffffffffffffffff"} {
		w := httptest.NewRecorder()
		serveAndroidAppsList(w, r, st, id)
		if strings.Contains(w.Body.String(), "ru.sberbankmobile") {
			t.Fatal("unknown subID leaked list")
		}
	}
	w = httptest.NewRecorder()
	post := httptest.NewRequest("POST", r.URL.String(), nil)
	serveAndroidAppsList(w, post, st, subID)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST code=%d", w.Code)
	}
	if err := st.SetSetting("exclude_apps", `{"enabled":true,"extra_packages":["bad\r\nX-Test: injected"]}`); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	serveAndroidAppsList(w, r, st, subID)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "ru.sberbankmobile") {
		t.Errorf("corrupt policy must fail closed: %d %s", w.Code, w.Body.String())
	}
}
