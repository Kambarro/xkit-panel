package subscription

import (
	"strings"
	"testing"
	"time"
)

func TestNeonSubscription(t *testing.T) {
	d := PageData{Name: `Alex <test>`, Domain: "vpn.example", SubURL: "https://vpn.example/custom/abc", Locale: "ru", Platform: "android", UsedBytes: 5 << 30, QuotaBytes: 10 << 30, Expiry: time.Now().Add(48 * time.Hour).Unix(), QRDataURL: "data:image/png;base64,AAA", Links: []string{`vless://test#one'"<script>`, "tg://proxy?x=1&y=2"}, AdsBlock: 2, RoutingDeeplink: "happ://routing/onadd/abc", AppPackages: []string{"example.app"}, AmneziaVPNLink: "vpn://example", AmneziaFrames: []string{"frame-one", "frame-two"}}
	s := RenderPage(d)
	for _, key := range []string{`id="theme"`, `id="copy"`, `id="url"`, `Alex &lt;test&gt;`, d.SubURL, d.QRDataURL, `<progress value="50"`, `Активна`, `Как подключиться`, `id="country-sel"`, `id="ads-sel"`, `value="2" selected`, d.RoutingDeeplink, `id="android-apps-list"`, `format=android-apps`, d.AmneziaVPNLink, d.SubURL + "/amnezia?format=conf", "frame-one", "frame-two", "setInterval(s,700)", "/ads-block", "/country", "noindex,nofollow"} {
		if !strings.Contains(s, key) {
			t.Errorf("missing %s", key)
		}
	}
	if strings.Count(s, `class="link-card"`) != len(d.Links) {
		t.Error("import links lost")
	}
	for _, bad := range []string{"example.invalid/demo", "ДЕМО", "%!", `onclick="copyText('vless:`, "Alex <test>", `<script src=`} {
		if strings.Contains(s, bad) {
			t.Errorf("unexpected %q", bad)
		}
	}
}
func TestNeonStates(t *testing.T) {
	for _, c := range []struct {
		expiry, quota int64
		want          string
	}{{0, 0, "Active"}, {time.Now().Unix() - 10, 0, "Expired"}, {0, 10, "Limit reached"}} {
		s := RenderPage(PageData{Locale: "en", SubURL: "https://vpn.example/prefix/test", Expiry: c.expiry, QuotaBytes: c.quota, UsedBytes: 10})
		if !strings.Contains(s, ">"+c.want+"</span>") || strings.Contains(s, "awg-qr") || strings.Contains(s, "<progress ") != (c.quota > 0) || !strings.Contains(s, "Copy link") {
			t.Errorf("state %s", c.want)
		}
	}
}
