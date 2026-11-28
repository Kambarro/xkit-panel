package main

import (
	"strings"
	"testing"
)

func TestFingerprintEditorDefaultFirefox(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	if !strings.Contains(html, "(d.fingerprint||'firefox')") {
		t.Fatal("empty fingerprint must select firefox in protocol editor")
	}
	if strings.Contains(html, "(d.fingerprint||'chrome')") {
		t.Fatal("protocol editor still defaults to chrome")
	}
}
