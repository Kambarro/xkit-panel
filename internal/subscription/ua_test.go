package subscription

import "testing"

func TestFilterLinksByUA(t *testing.T) {
	links := []string{
		"vless://u@h:443?type=ws#n1",
		"vmess://eyJ2IjoiMiJ9",
		"hysteria2://p@h:443#hy",
		"tuic://p@h:443#tu",
		"naive+https://u:p@h:443#nv",
	}
	cases := []struct {
		name string
		ua   string
		want []string
	}{
		{"unknown — отдаём всё", "curl/8.0", links},
		{"пустой UA — всё", "", links},
		{
			"v2rayNG без QUIC",
			"Mozilla/5.0 v2rayNG/1.9.0",
			[]string{"vless://u@h:443?type=ws#n1", "vmess://eyJ2IjoiMiJ9"},
		},
		{
			"Clash — всё кроме naive",
			"clash-verge/v2.0 mihomo",
			[]string{"vless://u@h:443?type=ws#n1", "vmess://eyJ2IjoiMiJ9", "hysteria2://p@h:443#hy", "tuic://p@h:443#tu"},
		},
		{
			"Happ — без naive",
			"Happ/2.12.0 (iPhone)",
			[]string{"vless://u@h:443?type=ws#n1", "vmess://eyJ2IjoiMiJ9", "hysteria2://p@h:443#hy", "tuic://p@h:443#tu"},
		},
		{
			"Hiddify — всё",
			"Hiddify/2.5.7",
			links,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := FilterLinksByUA(c.ua, links)
			if len(got) != len(c.want) {
				t.Fatalf("len=%d, want %d (%v)", len(got), len(c.want), got)
			}
			for i := range c.want {
				if got[i] != c.want[i] {
					t.Fatalf("got[%d]=%q, want %q", i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestLinkScheme(t *testing.T) {
	cases := map[string]string{
		"vless://a":       "vless",
		"NAIVE+HTTPS://a": "naive+https",
		"мусор":           "",
		"://б":            "",
	}
	for in, want := range cases {
		if got := linkScheme(in); got != want {
			t.Errorf("linkScheme(%q)=%q, want %q", in, got, want)
		}
	}
}
