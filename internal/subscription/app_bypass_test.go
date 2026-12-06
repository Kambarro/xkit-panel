package subscription

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAppBypassHeaders(t *testing.T) {
	packages := []string{"ru.sberbankmobile", "com.example.Extra"}
	for _, tc := range []struct {
		name, ua, os, provider, listKey string
		want                            bool
	}{
		{"incy", "INCY/1.0/android", "", "", "Per-App-Proxy-List", true},
		{"incy-os-header", "incy/1.0", "android", "", "Per-App-Proxy-List", true},
		{"happ-provider", "Happ/3.0/Android", "android", "provider_123", "Per-App-Proxy-List-Set", true},
		{"happ-needs-provider", "Happ/3.0/Android", "android", "", "", false},
		{"ios", "INCY/1.0/ios", "ios", "", "", false},
		{"conflicting-os", "INCY/1.0/ios", "android", "", "", false},
		{"unknown-os", "INCY/1.0", "", "", "", false},
		{"windows", "Happ/3.0/windows", "windows", "provider_123", "", false},
		{"unsupported", "Hiddify/5.0/android", "android", "", "", false},
		{"substring-not-client", "NotINCY/1.0/android", "android", "", "", false},
		{"browser", "Mozilla/5.0 (Android 16)", "android", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://example.invalid/sub", nil)
			r.Header.Set("User-Agent", tc.ua)
			r.Header.Set("x-device-os", tc.os)
			h := AppBypassHeaders(r, packages, tc.provider)
			if !tc.want {
				if len(h) != 0 {
					t.Fatalf("unexpected provider overrides: %v", h)
				}
				return
			}
			if h.Get("Per-App-Proxy-Mode") != "bypass" || h.Get(tc.listKey) != strings.Join(packages, ",") {
				t.Fatalf("wrong bypass headers: %v", h)
			}
			if strings.HasPrefix(strings.ToLower(tc.ua), "incy") && h.Get("Per-App-Proxy-Enable") != "1" {
				t.Fatalf("INCY must explicitly enable per-app mode: %v", h)
			}
			if strings.HasPrefix(strings.ToLower(tc.ua), "happ") && (h.Get("Providerid") != tc.provider || h.Get("Per-App-Proxy-List") != "") {
				t.Fatalf("Happ must replace, not append, and include provider ID: %v", h)
			}
		})
	}
	r := httptest.NewRequest("GET", "https://example.invalid/sub", nil)
	r.Header.Set("User-Agent", "INCY/1.0/android")
	if h := AppBypassHeaders(r, nil, ""); len(h) != 0 {
		t.Fatalf("empty list must not override local settings: %v", h)
	}
}

func TestAndroidAppsFormat(t *testing.T) {
	f, page := DetectFormat("Mozilla/5.0 (Android)", "text/html", "android-apps")
	if f != "android-apps" || page {
		t.Fatalf("manual list must be explicit, not raw links/HTML: %s %v", f, page)
	}
}
