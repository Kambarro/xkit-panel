package subscription

import "testing"

// TestLinkLabelProtocolNames — ссылки без remark подписываются понятным именем
// протокола, а не сырой схемой (владелец: «амнезия просто подписана как vpn»).
func TestLinkLabelProtocolNames(t *testing.T) {
	cases := map[string]string{
		"vpn://H4sIAAAA_example": "AmneziaWG",
		"tg://proxy?server=1.2.3.4&port=443&secret=ee00": "Telegram MTProto",
		"vless://uuid@host:443?type=ws&security=tls": "VLESS",
		"trojan://pass@host:443":                     "Trojan",
		"hysteria2://pass@host:8443":                 "Hysteria2",
	}
	for link, want := range cases {
		if got := linkLabel(link, 0, false); got != want {
			t.Fatalf("linkLabel(%q) = %q, want %q", link, got, want)
		}
	}
}

// remark имеет приоритет над схемой (протокол+страна из подписки).
func TestLinkLabelRemarkPriority(t *testing.T) {
	link := "vless://uuid@host:443?type=xhttp#Kalsi%20%5BNL%5D%20(vless-xhttp)"
	if got := linkLabel(link, 0, false); got != "[NL] (vless-xhttp)" {
		t.Fatalf("remark label = %q", got)
	}
}