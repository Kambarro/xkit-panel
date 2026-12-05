package main

import (
	"strings"
	"testing"
)

func TestClientStatusUsesEnabledInTableAndCards(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "if(id==='clients')")
	end := strings.Index(html, "if(id==='nodes')")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("clients block not found")
	}
	block := html[start:end]
	if strings.Contains(block, "c.in_sub") {
		t.Fatal("client status must not use inbound-only in_sub field")
	}
	enabledClass := "${c.enabled?'client-enabled':'client-disabled'}"
	if got := strings.Count(block, enabledClass); got != 2 {
		t.Fatalf("enabled status class appears %d times, want table+cards", got)
	}
}
