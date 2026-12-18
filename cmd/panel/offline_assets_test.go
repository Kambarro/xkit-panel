package main

import (
	"bytes"
	"html/template"
	"strings"
	"testing"
)

func TestOfflinePanelStyles(t *testing.T) {
	for _, page := range []string{"web/index.html", "web/static/mockup.html"} {
		t.Run(page, func(t *testing.T) {
			src, err := webFS.ReadFile(page)
			if err != nil {
				t.Fatal(err)
			}
			html := string(src)
			if page == "web/index.html" {
				var buf bytes.Buffer
				tmpl := template.Must(template.ParseFS(webFS, page))
				if err := tmpl.Execute(&buf, map[string]string{"Theme": "dark", "Locale": "ru"}); err != nil {
					t.Fatal(err)
				}
				html = buf.String()
			}
			head, _, _ := strings.Cut(html, "</head>")
			for _, forbidden := range []string{"<script", `rel="stylesheet"`, "@import", "ZgotmplZ"} {
				if strings.Contains(head, forbidden) {
					t.Errorf("unexpected %q in head", forbidden)
				}
			}
			_, css, ok := strings.Cut(head, `<style id="panel-utilities">`)
			if !ok {
				t.Fatal("missing inline utilities")
			}
			css, _, _ = strings.Cut(css, "</style>")
			if len(css) > 32768 || strings.Contains(css, "url(") {
				t.Fatal("expected compact self-contained CSS")
			}
			if page == "web/index.html" {
				for _, selector := range []string{`.min-h-screen{`, `.py-2\.5{`, `.text-\[11px\]{`, `.rounded-full{`,
					// Runtime country status, wizard selections and responsive controls.
					`.border-bad\/40{`, `.text-ok{`, `.text-warn{`, `.text-bad{`, `.opacity-60{`, `.md\:px-3{`, `.hidden{display:none}`} {
					if !strings.Contains(css, selector) {
						t.Errorf("missing %s", selector)
					}
				}
			}
		})
	}
}
