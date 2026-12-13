package tgproxy

// manager_buildconfig_test.go — контрактный тест buildConfig vs real 3.5.17 schema.
// Config verified loading against real binary in scratch (no schema errors).

import (
	"strings"
	"testing"
)

func TestBuildConfigSchema(t *testing.T) {
	m := &Manager{
		domain:   "proxy.example.com",
		webSlug:  "telegram/web",
		webSecret: "dd0123456789abcdef0123456789abcdef",
		webAdTag: "aabbccddeeff00112233445566778899",
		carrier:  "websocket-lanes",
		socks:    "127.0.0.1:19090",
		publicIP: "203.0.113.10",
	}
	conf := m.buildConfig()

	// 1. decoy.mode (NOT type) — upstream requires "mode"
	if !strings.Contains(conf, "mode = \"http_upstream\"") {
		t.Error("missing decoy.mode = \"http_upstream\"")
	}
	if strings.Contains(conf, "type = \"http_upstream\"") {
		t.Error("has decoy.type — must be decoy.mode (R05: binary rejects type)")
	}

	// 2. public_addr = IP:443 (concrete IP, not hostname)
	if !strings.Contains(conf, "public_addr = \"203.0.113.10:443\"") {
		t.Error("missing public_addr with concrete IP:443")
	}
	if strings.Contains(conf, "public_addr = \"proxy.example.com:443\"") {
		t.Error("public_addr uses hostname — upstream requires concrete IP (R05)")
	}

	// 3. [access.users] with raw hex (dd prefix stripped)
	if !strings.Contains(conf, "[access.users]") {
		t.Error("missing [access.users] section")
	}
	if !strings.Contains(conf, "default = \"0123456789abcdef0123456789abcdef\"") {
		t.Error("access.users must have raw 32hex (dd prefix stripped from stored secret)")
	}
	if strings.Contains(conf, "default = \"dd0123456789") {
		t.Error("access.users has dd prefix — must be raw hex only")
	}

	// 4. web_trusted_proxy_cidrs (required for transport=web)
	if !strings.Contains(conf, "web_trusted_proxy_cidrs") {
		t.Error("missing web_trusted_proxy_cidrs (required for transport=web)")
	}

	// 5. [[upstreams]] with type=socks5 and address
	if !strings.Contains(conf, "[[upstreams]]") {
		t.Error("missing [[upstreams]] for SOCKS cascade")
	}
	if !strings.Contains(conf, "type = \"socks5\"") {
		t.Error("missing upstreams[].type = \"socks5\"")
	}
	if !strings.Contains(conf, "address = \"127.0.0.1:19090\"") {
		t.Error("missing upstreams[].address")
	}

	// 6. fail-closed: use_middle_proxy + me2dc_fallback=false
	if !strings.Contains(conf, "use_middle_proxy = true") {
		t.Error("missing general.use_middle_proxy = true (SOCKS cascade)")
	}
	if !strings.Contains(conf, "me2dc_fallback = false") {
		t.Error("missing me2dc_fallback = false (fail-closed: no direct exit)")
	}

	// 7. ad_tag in [general] (not in profile)
	if !strings.Contains(conf, "ad_tag = \"aabbccddeeff00112233445566778899\"") {
		t.Error("missing general.ad_tag")
	}

	// 8. profile has user= but NO secret= field (secret comes from access.users)
	if !strings.Contains(conf, "user = \"default\"") {
		t.Error("missing profile user = \"default\"")
	}
	// check profile section doesn't have secret field
	profIdx := strings.Index(conf, "[[web.vhosts.profiles]]")
	if profIdx >= 0 {
		profSection := conf[profIdx:]
		endIdx := strings.Index(profSection, "\n[[")
		if endIdx < 0 {
			endIdx = len(profSection)
		}
		profSection = profSection[:endIdx]
		if strings.Contains(profSection, "secret = ") {
			t.Error("profile has secret= field — upstream doesn't accept it (secret is in access.users)")
		}
	}

	// 9. proxy_protocol = false (required for web transport)
	if !strings.Contains(conf, "proxy_protocol = false") {
		t.Error("missing proxy_protocol = false (required for transport=web)")
	}
}

func TestBuildConfigNoSocksOmitsUpstreams(t *testing.T) {
	m := &Manager{
		domain:   "example.com",
		webSlug:  "slug",
		webSecret: "dd0123456789abcdef0123456789abcdef",
		publicIP: "203.0.113.10",
	}
	conf := m.buildConfig()
	if strings.Contains(conf, "[[upstreams]]") {
		t.Error("buildConfig with empty socks should NOT emit [[upstreams]]")
	}
	// use_middle_proxy + me2dc_fallback still present (fail-closed even without upstream)
	if !strings.Contains(conf, "me2dc_fallback = false") {
		t.Error("me2dc_fallback=false must always be present")
	}
}

func TestBuildConfigNoAdTagOmitsIt(t *testing.T) {
	m := &Manager{
		domain:   "example.com",
		webSlug:  "slug",
		webSecret: "dd0123456789abcdef0123456789abcdef",
		publicIP: "203.0.113.10",
		socks:    "127.0.0.1:19090",
	}
	conf := m.buildConfig()
	if strings.Contains(conf, "ad_tag =") {
		t.Error("buildConfig with empty adTag should NOT emit ad_tag (don't add nonexistent field)")
	}
}
