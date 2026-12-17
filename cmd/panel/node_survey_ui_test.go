package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestNodeHubSurveyAndDiagnostics(t *testing.T) {
	html := nodeControlsHTML(t)
	hub := fnBody(html, "async function openNodeHub(", "let passportPollTimer")
	re := regexp.MustCompile(`<button\b[^>]*onclick="openNodeSurvey\([^>]+>`)
	if len(re.FindAllString(hub, -1)) != 1 || !strings.Contains(hub, `onclick="testTunnel(`) {
		t.Fatal("node hub must retain both transport survey and tunnel check")
	}
	for _, id := range []string{"ns-tunnel", "ns-capacity", "nt-mtu", "nm-body", "ns-name"} {
		attr := `id="` + id + `"`
		if !strings.Contains(hub, attr) || strings.Count(html, attr) != 1 {
			t.Errorf("expected one hub control %s", id)
		}
	}
	for _, legacy := range []string{"toggleNodeMenu", "openNodeManage", "openNodeSettingsModal", "openNodeSettings", "testNodeTunnel", "retunnelNode", "openNodeCapacity", "openNodeTransport"} {
		if strings.Contains(html, "function "+legacy+"(") {
			t.Errorf("obsolete entry point %s", legacy)
		}
	}
	if strings.Contains(html, `[id^="nm-"]`) {
		t.Fatal("global menu listener also hides diagnostic results")
	}
}

func TestNodeSurveyTotalComesFromProgress(t *testing.T) {
	html := nodeControlsHTML(t)
	start := strings.Index(html, "function renderSurvey(")
	end := strings.Index(html[start:], "async function surveyUseTransport")
	if start < 0 || end < 0 {
		t.Fatal("renderSurvey not found")
	}
	render := html[start : start+end]
	if strings.Contains(render, "const total=5") || !strings.Contains(render, "m[2]") {
		t.Fatal("survey total must come from N/M progress with fallback")
	}
}

func TestNodeSurveyCompletionKeepsResultsVisible(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "async function pollNodeSurvey(")
	end := strings.Index(html[start:], "async function startNodeSurvey(")
	if start < 0 || end < 0 {
		t.Fatal("не найден polling survey")
	}
	poll := html[start : start+end]
	if strings.Contains(poll, "loadScreen(") || strings.Contains(poll, "closeModal(") {
		t.Error("после survey нельзя закрывать модалку или перезагружать экран с результатами")
	}
}
