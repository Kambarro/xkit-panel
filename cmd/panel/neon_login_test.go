package main

import (
	"bytes"
	"html/template"
	"strings"
	"testing"
)

func TestNeonLoginLayout(t *testing.T) {
	tmpl := template.Must(template.ParseFS(webFS, "web/login.html"))
	for _, theme := range []string{"light", "dark"} {
		var b bytes.Buffer
		if err := tmpl.Execute(&b, map[string]any{"Base": "/test", "Theme": theme, "Locale": "ru", "Error": true}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`class="leap-art"`, `class="signature"`, `action="/test/login"`, `name="username"`, `autocomplete="current-password"`, `role="alert"`, `id="lang-btn"`} {
			if !strings.Contains(b.String(), want) {
				t.Errorf("missing: %s", want)
			}
		}
	}
}
