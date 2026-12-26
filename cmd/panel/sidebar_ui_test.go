package main

import (
	"regexp"
	"strings"
	"testing"
)

// A short viewport makes the rail scrollable. No compact-height override
// may move the toggle into the logo row or clip it to the scrolling rail.
func TestSidebarToggleStaysOnRailEdge(t *testing.T) {
	html := expertHTML(t)
	rules := regexp.MustCompile(`\.sidebar-toggle\s*\{([^{}]*)\}`).FindAllStringSubmatch(html, -1)
	var centered bool
	for _, rule := range rules {
		css := strings.ReplaceAll(rule[1], " ", "")
		if strings.Contains(css, "top:") && !strings.Contains(css, "top:50%") {
			t.Fatalf("sidebar toggle moved off center: %s", css)
		}
		centered = centered || (strings.Contains(css, "position:fixed") &&
			strings.Contains(css, "top:50%") && strings.Contains(css, "left:var(--rail)"))
	}
	if !centered {
		t.Fatal("sidebar toggle must track the rail independently of scrolling")
	}
}
