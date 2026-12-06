package subscription

import (
	"net/http"
	"regexp"
	"strings"
)

var appBypassClient = regexp.MustCompile(`(?i)^(incy|happ)(?:/|\s|$)`)

// AppBypassHeaders accepts the canonical, validated Android package list. It
// never sends Android package IDs to desktop/iOS or unknown client families.
// Happ's advanced parameters need an owner-supplied ProviderID; absence is not
// permission to guess one or to overwrite the subscriber's local settings.
func AppBypassHeaders(r *http.Request, packages []string, happProviderID string) http.Header {
	h := make(http.Header)
	match := appBypassClient.FindStringSubmatch(strings.TrimSpace(r.UserAgent()))
	if len(packages) == 0 || len(match) != 2 {
		return h
	}
	platform := PlatformByUA(r.UserAgent())
	os := strings.ToLower(strings.TrimSpace(r.Header.Get("x-device-os")))
	if (os != "" && os != "android") || (platform != "unknown" && platform != "android") {
		return h
	}
	if platform != "android" && os != "android" {
		return h
	}
	csv := strings.Join(packages, ",")
	switch strings.ToLower(match[1]) {
	case "incy":
		h.Set("Per-App-Proxy-Enable", "1")
		h.Set("Per-App-Proxy-Mode", "bypass")
		h.Set("Per-App-Proxy-List", csv)
	case "happ":
		if happProviderID == "" {
			return h
		}
		h.Set("Providerid", happProviderID)
		h.Set("Per-App-Proxy-Mode", "bypass")
		h.Set("Per-App-Proxy-List-Set", csv)
	}
	return h
}
