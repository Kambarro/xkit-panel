package main

import (
	"bytes"
	"html/template"
	"os/exec"
	"strings"
	"testing"
)

// Exercise the actual SVG generator with a short peak followed by a flat line.
func TestNeonCompactPeakAndGap(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("JavaScript runtime not installed")
	}
	src, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(src), "function smoothPath(")
	body, _, end := strings.Cut(rest, "\n}")
	if !ok || !end {
		t.Fatal("missing chart generator")
	}
	js := "function smoothPath(" + body + "\n}\n" + `
 const id=x=>x;
 const points=[0,10,0,0].map((val,ts)=>({ts,val}));
 const d=smoothPath(points,id,id,10);
 if(d.includes('-')||!d.includes('1.00,10.00'))throw Error('false negative dip or lost peak: '+d);
 const split=smoothPath([...points,{ts:100,val:2}],id,id,10);
 if(split.split('M').length!==3)throw Error('missing data must split the line');`
	if out, err := exec.Command(node, "-e", js).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestNeonCompactDirectory(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	for _, key := range []string{`id="directory-search"`, `id="directory-sort"`, `id="directory-filter"`,
		`id="node-page"`, `data-group="network"`, `class="metric-line"`,
		`id="rental-list"`, `id="resource-details"`, `id="client-ticket"`, `id="rental-next"`, `id="rail-stats"`,
	} {
		if !strings.Contains(html, key) {
			t.Errorf("missing %s", key)
		}
	}
	for _, path := range []string{"/api/clients/devices?email=", "/api/balancer'"} {
		if strings.Count(html, "fetch(BASE+'"+path) != 1 {
			t.Errorf("unexpected request count %s", path)
		}
	}
}

func TestNeonCompactShell(t *testing.T) {
	tmpl := template.Must(template.ParseFS(webFS, "web/index.html"))
	for locale, theme := range map[string]string{"ru": "dark", "en": "light"} {
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, map[string]string{"Theme": theme, "Locale": locale}); err != nil {
			t.Fatal(err)
		}
		html := buf.String()
		for _, id := range []string{"art-picker", "mobile-art", "panel-art", "expert-toggle-mob", "expert-toggle", "dash-resources", "side-disk", "dt-chart"} {
			if strings.Count(html, `id="`+id+`"`) != 1 {
				t.Errorf("%s: missing or duplicate %s", locale, id)
			}
		}
		if strings.Count(html, "data:image/webp;base64,") < 11 || !strings.Contains(html, "prefers-reduced-motion") {
			t.Error("missing offline scenes or motion fallback")
		}
		_, main, found := strings.Cut(html, `<section id="dash"`)
		dash, _, end := strings.Cut(main, `<section id="bal"`)
		if !found || !end || !strings.Contains(dash, `id="side-cpu"`) {
			t.Error("resource strip unavailable on mobile")
		}
	}
}
