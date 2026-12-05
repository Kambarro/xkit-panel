package main

import (
	"strings"
	"testing"
)

func TestNodeMTUUIUsesPersistedValue(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	load := jsFunctionBody(t, html, "loadNodeMTU", "probeNodeMTU")
	for _, want := range []string{"/api/nodes", "x.id===id", "n.mtu>0", "el.value=n.mtu", "el.placeholder=d.node||1280"} {
		if !strings.Contains(load, want) {
			t.Errorf("loadNodeMTU missing %q", want)
		}
	}
	save := jsFunctionBody(t, html, "saveNodeMTU", "changeTransport")
	if !strings.Contains(save, "el.value=d.mtu") {
		t.Error("saveNodeMTU must replace input value with effective response MTU")
	}
}

func jsFunctionBody(t *testing.T, html, name, next string) string {
	t.Helper()
	start := strings.Index(html, "async function "+name+"(")
	if start < 0 {
		t.Fatalf("function %s not found", name)
	}
	end := strings.Index(html[start:], "async function "+next+"(")
	if end < 0 {
		t.Fatalf("function %s not found after %s", next, name)
	}
	return html[start : start+end]
}
