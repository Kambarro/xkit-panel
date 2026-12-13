package api

// tgproxy_enable_test.go — TDD-тесты для Blocker 2: explicit enable, AdTag, IP validation.

import (
	"net"
	"testing"
)

// --- resolveAdTag: *string body → effective value ---

func TestResolveAdTagNilPreservesStored(t *testing.T) {
	// nil = not provided in JSON → preserve stored value
	effective := resolveAdTag(nil, "existing-tag")
	if effective != "existing-tag" {
		t.Errorf("nil bodyAdTag should preserve stored: got %q, want %q", effective, "existing-tag")
	}
}

func TestResolveAdTagExplicitValue(t *testing.T) {
	v := "new-tag"
	effective := resolveAdTag(&v, "old-tag")
	if effective != "new-tag" {
		t.Errorf("explicit bodyAdTag should override: got %q, want %q", effective, "new-tag")
	}
}

func TestResolveAdTagExplicitEmptyClears(t *testing.T) {
	// empty string = explicit clear → effective is ""
	v := ""
	effective := resolveAdTag(&v, "old-tag")
	if effective != "" {
		t.Errorf("explicit empty bodyAdTag should clear: got %q, want empty", effective)
	}
}

// --- validatePublicIP ---

func TestValidatePublicIPValid(t *testing.T) {
	for _, ip := range []string{"203.0.113.10", "127.0.0.1", "::1", "2001:db8::1"} {
		if err := validatePublicIP(ip); err != nil {
			t.Errorf("validatePublicIP(%q): unexpected error: %v", ip, err)
		}
	}
}

func TestValidatePublicIPEmpty(t *testing.T) {
	if err := validatePublicIP(""); err == nil {
		t.Error("validatePublicIP(\"\") should fail")
	}
}

func TestValidatePublicIPInvalid(t *testing.T) {
	if err := validatePublicIP("not-an-ip"); err == nil {
		t.Error("validatePublicIP(\"not-an-ip\") should fail")
	}
	if err := validatePublicIP("proxy.example.com"); err == nil {
		t.Error("validatePublicIP hostname should fail — upstream requires concrete IP")
	}
}

// --- isValidSlug (migration check) ---

func TestIsValidSlug(t *testing.T) {
	valid := []string{"abc123", "telegram_web", "a-b-c", "0", "abcdef0123"}
	for _, s := range valid {
		if !isValidSlug(s) {
			t.Errorf("isValidSlug(%q) = false, want true", s)
		}
	}
	invalid := []string{"", "has space", "has/slash", "has+plus", "кириллица", "-leading-dash"}
	for _, s := range invalid {
		if isValidSlug(s) {
			t.Errorf("isValidSlug(%q) = true, want false", s)
		}
	}
}

// --- ensure non-regression: net.ParseIP is used ---
var _ = net.ParseIP
