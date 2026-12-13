package main

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Go embeds the UI as text, so go build does not validate its JavaScript.
// This must run in release checks: a syntax error disables the entire panel.
func TestPanelInlineJavaScriptSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("Node.js is required to validate the embedded panel JavaScript")
	}
	re := regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script\s*>`)
	checked := 0
	for _, match := range re.FindAllStringSubmatch(nodeControlsHTML(t), -1) {
		if strings.TrimSpace(match[1]) == "" {
			continue
		}
		checked++
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, node, "--check", "--input-type=commonjs")
		cmd.Stdin = strings.NewReader(match[1])
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Errorf("inline script %d cannot start: %v\n%s", checked, err, out)
		}
	}
	if checked == 0 {
		t.Fatal("no inline JavaScript found")
	}
}

func TestTelegramProxyCardRenders(t *testing.T) {
	html := nodeControlsHTML(t)
	start := strings.Index(html, "function tgRows(t){")
	end := strings.Index(html, "async function toggleTGProto(")
	if start < 0 || end <= start {
		t.Fatal("Telegram proxy renderer not found")
	}
	js := `const assert = require('node:assert/strict');
let locale='ru';
` + uiEscapingFunction(t) + "\n" + html[start:end] + `
assert.equal(tgRows(null), '');
for (const language of ['ru', 'en']) {
  locale = language;
  for (const enabled of [false, true]) {
    const result = tgRows({web:{enabled, running:enabled, slug:'fixture',
      carrier:'websocket-lanes', url:'https://example.com/fixture/',
      link:'tg://webproxy?server=example.com%2Ffixture&secret=fixture'},
      tunnel_node:'node.example.com',version:'fixture',latest:'next',update_available:true});
    assert.equal((result.match(/Telegram Web Proxy/g)||[]).length, 1);
    assert.equal((result.match(/onchange="toggleTGProto\('web'/g)||[]).length, 1);
    assert.ok(!result.includes('Telegram MTProto'));
    assert.ok(result.includes('updateTelemt()'));
    if (enabled) assert.ok(result.includes('https://example.com/fixture/'));
  }
}
console.log('Telegram card: ru/en, enabled/disabled OK');
`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(js)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Telegram card is not executable: %v\n%s", err, out)
	}
}
