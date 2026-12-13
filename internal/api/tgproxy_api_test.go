package api

// tgproxy_api_test.go — тесты чистых функций tgproxy_api (без /etc операций).

import (
	"strings"
	"testing"
)

// --- parseChecksumDigestAndName: upstream .sha256 = "<digest>  <filename>" ---

func TestParseChecksumDigestRealFormat(t *testing.T) {
	// Real upstream checksum (97 bytes): digest + two spaces + filename
	content := "0570762ddcd79530d666b09e955b955bb52c9e134cc8b8ed1a0f50ad28d58a0e  telemt-x86_64-linux-gnu.tar.gz"
	digest, filename := parseChecksumDigestAndName(content)
	wantD := "0570762ddcd79530d666b09e955b955bb52c9e134cc8b8ed1a0f50ad28d58a0e"
	if digest != wantD {
		t.Fatalf("digest: got %q want %q", digest, wantD)
	}
	if filename != "telemt-x86_64-linux-gnu.tar.gz" {
		t.Fatalf("filename: got %q want telemt-x86_64-linux-gnu.tar.gz", filename)
	}
}

func TestParseChecksumDigestEmpty(t *testing.T) {
	d, f := parseChecksumDigestAndName("")
	if d != "" || f != "" {
		t.Error("empty checksum should return empty digest+filename")
	}
	d, f = parseChecksumDigestAndName("  \n  ")
	if d != "" || f != "" {
		t.Error("whitespace-only checksum should return empty")
	}
}

func TestParseChecksumDigestRejectsNonHex(t *testing.T) {
	d, f := parseChecksumDigestAndName("not-a-hex-digest  filename")
	if d != "" || f != "" {
		t.Error("non-hex digest should be rejected")
	}
	d, f = parseChecksumDigestAndName("abc123  filename")
	if d != "" || f != "" {
		t.Error("short digest (not 64 chars) should be rejected")
	}
}

func TestParseChecksumDigestRejectsMissingFilename(t *testing.T) {
	// valid digest but no filename — must reject (fail-closed)
	d, f := parseChecksumDigestAndName("0570762ddcd79530d666b09e955b955bb52c9e134cc8b8ed1a0f50ad28d58a0e")
	if d != "" || f != "" {
		t.Error("checksum without filename should be rejected (filename validation)")
	}
}

// --- normalizeTelemtVersion: "telemt 3.5.17" → "3.5.17" ---

func TestNormalizeTelemtVersion(t *testing.T) {
	cases := map[string]string{
		"telemt 3.5.17":          "3.5.17",
		"Telemt MTProxy v3.5.17": "3.5.17",
		"3.5.17":                 "3.5.17",
		"  telemt 3.5.17  \n":    "3.5.17",
		"":                       "",
	}
	for raw, want := range cases {
		got := normalizeTelemtVersion(raw)
		if got != want {
			t.Errorf("normalizeTelemtVersion(%q) = %q, want %q", raw, got, want)
		}
	}
}

// --- insertTGWebBlock / removeTGWebBlock ---

func TestInsertTGWebBlock(t *testing.T) {
	conf := `server {
    listen 8443 ssl;
    server_name proxy.example.com;
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
`
	modified := insertTGWebBlock(conf, "telegram/web")
	if !strings.Contains(modified, "# XKIT-TGWEB-LOC") {
		t.Error("insertTGWebBlock: marker not inserted")
	}
	if !strings.Contains(modified, "location ^~ /telegram/web/") {
		t.Error("insertTGWebBlock: WEB location not inserted")
	}
	if !strings.Contains(modified, "location = /telegram/web") {
		t.Error("insertTGWebBlock: no-slash exact location not inserted")
	}
}

func TestInsertTGWebBlockReplacesExisting(t *testing.T) {
	conf := `server {
    listen 8443 ssl;
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
# XKIT-TGWEB-LOC
location ^~ /old-slug/ {
    proxy_pass http://127.0.0.1:18080;
}
# /XKIT-TGWEB-LOC
}
`
	modified := insertTGWebBlock(conf, "new-slug")
	if strings.Contains(modified, "old-slug") {
		t.Error("insertTGWebBlock: old slug not replaced")
	}
	if !strings.Contains(modified, "new-slug") {
		t.Error("insertTGWebBlock: new slug not inserted")
	}
	// only one marker pair
	if strings.Count(modified, "# XKIT-TGWEB-LOC") != 1 {
		t.Errorf("insertTGWebBlock: expected 1 marker, got %d", strings.Count(modified, "# XKIT-TGWEB-LOC"))
	}
}

func TestRemoveTGWebBlock(t *testing.T) {
	conf := `server {
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
# XKIT-TGWEB-LOC
location ^~ /slug/ {
    proxy_pass http://127.0.0.1:18080;
}
location = /slug {
    proxy_pass http://127.0.0.1:18080;
}
# /XKIT-TGWEB-LOC
}
`
	removed := removeTGWebBlock(conf)
	if strings.Contains(removed, "XKIT-TGWEB-LOC") {
		t.Error("removeTGWebBlock: marker still present")
	}
	if strings.Contains(removed, "18080") {
		t.Error("removeTGWebBlock: WEB location still present")
	}
	if !strings.Contains(removed, "proxy_pass http://127.0.0.1:8000") {
		t.Error("removeTGWebBlock: other locations should be preserved")
	}
}

func TestRemoveTGWebBlockNoMarker(t *testing.T) {
	conf := `server { location / { proxy_pass http://127.0.0.1:8000; } }`
	removed := removeTGWebBlock(conf)
	if removed != conf {
		t.Error("removeTGWebBlock: should be no-op when no marker present")
	}
}

// --- ensureDecoyServer / removeDecoyServer ---

func TestEnsureDecoyServerAdds(t *testing.T) {
	conf := "server { listen 443; }\n"
	modified := ensureDecoyServer(conf)
	if !strings.Contains(modified, "listen 127.0.0.1:8081") {
		t.Error("ensureDecoyServer: 8081 server not added")
	}
	if !strings.Contains(modified, "# XKIT-TGWEB-DECOY") {
		t.Error("ensureDecoyServer: marker not added")
	}
}

func TestEnsureDecoyServerSkipsExisting(t *testing.T) {
	// Real fixture uses "listen 127.0.0.1:8081" — must be detected (:8081 check)
	conf := "server { listen 127.0.0.1:8081; }\n"
	modified := ensureDecoyServer(conf)
	if strings.Contains(modified, "XKIT-TGWEB-DECOY") {
		t.Error("ensureDecoyServer: should not add when 8081 already present (listen 127.0.0.1:8081)")
	}
}

func TestRemoveDecoyServer(t *testing.T) {
	conf := "server { listen 443; }\n# XKIT-TGWEB-DECOY\nserver { listen 127.0.0.1:8081; }\n# /XKIT-TGWEB-DECOY\n"
	removed := removeDecoyServer(conf)
	if strings.Contains(removed, "XKIT-TGWEB-DECOY") {
		t.Error("removeDecoyServer: marker still present")
	}
	if strings.Contains(removed, "8081") {
		t.Error("removeDecoyServer: 8081 server still present")
	}
}
