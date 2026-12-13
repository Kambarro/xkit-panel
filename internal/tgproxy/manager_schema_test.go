package tgproxy

// manager_schema_test.go — контрактные тесты telemt 3.5.17 WEB schema.
// Источник: upstream docs_WEB_WEB_PROXY.en.md + реальный binary tag 3.5.17.

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// --- GenSlug: URL-safe canonical base_path ---

// base_path segments: [A-Za-z0-9][A-Za-z0-9_-]* (upstream contract).
var slugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func TestGenSlugIsURLSafeCanonical(t *testing.T) {
	for i := 0; i < 500; i++ {
		s := GenSlug()
		if !slugRe.MatchString(s) {
			t.Fatalf("GenSlug produced non-canonical slug %q (must match [A-Za-z0-9][A-Za-z0-9_-]*)", s)
		}
		if strings.ContainsAny(s, "+/") {
			t.Fatalf("GenSlug %q contains + or / — must be URL-safe", s)
		}
	}
}

// --- GenWebSecret: dd + 32 hex (16 raw bytes) ---

func TestGenWebSecretFormat(t *testing.T) {
	s, err := GenWebSecret()
	if err != nil {
		t.Fatal(err)
	}
	// dd prefix + 32 hex chars = 34 total
	if len(s) != 34 || !strings.HasPrefix(s, "dd") {
		t.Fatalf("GenWebSecret %q: want dd + 32hex (34 chars)", s)
	}
	hexPart := s[2:]
	if _, err := hex.DecodeString(hexPart); err != nil {
		t.Fatalf("GenWebSecret hex part %q invalid: %v", hexPart, err)
	}
}

// --- WebLink: path link format base64url(0x70 || 0xdd || raw16) ---

func TestWebLinkPathFormat(t *testing.T) {
	// dd secret = "dd" + 16 bytes hex
	ddSecret := "dd0123456789abcdef0123456789abcdef"
	link := WebLink("proxy.example.com", "telegram/web", ddSecret)

	// Must be tg://webproxy with server=HOST%2Fslug and base64url secret
	if !strings.HasPrefix(link, "tg://webproxy?") {
		t.Fatalf("not a webproxy link: %q", link)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse link: %v", err)
	}
	q := u.Query()

	// server must percent-encode HOST/slug
	server := q.Get("server")
	if server != "proxy.example.com/telegram/web" {
		t.Fatalf("server=%q want proxy.example.com/telegram/web", server)
	}

	// secret = base64url(0x70 || 0xdd || raw16)
	secretB64 := q.Get("secret")
	dec, err := base64.RawURLEncoding.DecodeString(secretB64)
	if err != nil {
		// also try StdEncoding (shouldn't be used but verify)
		t.Fatalf("secret %q not valid base64url: %v", secretB64, err)
	}
	if len(dec) != 18 || dec[0] != 0x70 || dec[1] != 0xdd {
		t.Fatalf("decoded secret % x: want 70 dd <16raw>", dec)
	}
	// verify the 16 raw bytes match the hex part of ddSecret
	rawHex := ddSecret[2:]
	expectedRaw, _ := hex.DecodeString(rawHex)
	if string(dec[2:]) != string(expectedRaw) {
		t.Fatalf("secret raw bytes mismatch: got % x want % x", dec[2:], expectedRaw)
	}
}

// Root link (empty slug): legacy hex secret format.
func TestWebLinkRootFormat(t *testing.T) {
	ddSecret := "dd0123456789abcdef0123456789abcdef"
	link := WebLink("proxy.example.com", "", ddSecret)
	u, _ := url.Parse(link)
	q := u.Query()
	if q.Get("server") != "proxy.example.com" {
		t.Fatalf("root server=%q want proxy.example.com", q.Get("server"))
	}
	if q.Get("secret") != ddSecret {
		t.Fatalf("root secret=%q want %q (legacy hex)", q.Get("secret"), ddSecret)
	}
}
