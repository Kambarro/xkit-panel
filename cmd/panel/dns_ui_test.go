package main

import (
	"strings"
	"testing"
)

func TestDNSUIInExpertRoutingSettings(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, `id="routing-mode-btns"`)
	end := strings.Index(html, `id="versions-list"`)
	if start < 0 || end < 0 || end <= start {
		t.Fatal("routing settings section not found")
	}
	section := html[start:end]
	for _, want := range []string{
		`data-expert`, `id="dns-domestic"`, `id="dns-remote"`, `class="hint-q"`,
		`onclick="saveDNS()"`, `https://dns.adguard-dns.com/dns-query`,
	} {
		if !strings.Contains(section, want) {
			t.Errorf("DNS UI missing %q", want)
		}
	}
	for _, want := range []string{`d.dns||{}`, `async function saveDNS()`, `{dns:{domestic,remote}}`} {
		if !strings.Contains(html, want) {
			t.Errorf("DNS UI script missing %q", want)
		}
	}
}
