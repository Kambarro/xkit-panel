package subscription

import (
	"strings"
	"testing"
)

func TestAppBypassListIsEscapedInPage(t *testing.T) {
	page := RenderPage(PageData{Locale: "en", Platform: "android", SubURL: "https://example.invalid/s/abc?format=page", AppPackages: []string{"com.example.App", "</textarea><script>alert('unsafe')</script>"}})
	if strings.Contains(page, "</textarea><script>alert('unsafe')</script>") || !strings.Contains(page, "&lt;/textarea&gt;&lt;script&gt;") {
		t.Fatal("package preview is not HTML escaped")
	}
	if !strings.Contains(page, "?format=android-apps") || strings.Contains(page, "?format=page?format=") {
		t.Fatal("download URL did not replace the format query")
	}
	if !strings.Contains(page, "Manual app setup") {
		t.Fatal("English manual instructions missing")
	}
}

func TestAppRecommendationsAreHonestAndScoped(t *testing.T) {
	for _, platform := range []string{"android", "ios", "windows", "mac", "unknown"} {
		t.Run(platform, func(t *testing.T) {
			page := RenderPage(PageData{Locale: "ru", Platform: platform, SubURL: "https://example.invalid/s/abc", Name: "test"})
			for _, removed := range []string{"Hiddify", "Streisand", "Shadowrocket", "V2Box", "Clash Verge", "NekoRay", "v2rayN (Windows)"} {
				if strings.Contains(page, removed) {
					t.Errorf("removed client still recommended: %s", removed)
				}
			}
			if !strings.Contains(page, "Android") || !strings.Contains(page, "tun") {
				t.Error("page must explain the Android-only scope and remaining VPN detection")
			}
			if platform == "android" || platform == "unknown" {
				for _, want := range []string{"INCY", "Happ", "ProviderID", "Ручная настройка", "v2rayNG", "NekoBox", "Karing"} {
					if !strings.Contains(page, want) {
						t.Errorf("missing client instructions: %s", want)
					}
				}
			} else if strings.Contains(page, `class="app-btn" href="https://play.google.com`) {
				t.Error("Android install links on another platform")
			}
		})
	}
}
