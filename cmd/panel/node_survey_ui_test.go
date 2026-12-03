package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestNodeSettingsTestButtonOpensSurvey(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "function openNodeSettingsModal(")
	end := strings.Index(html[start:], "let __countries=")
	if start < 0 || end < 0 {
		t.Fatal("не найден блок настроек ноды")
	}
	settings := html[start : start+end]
	re := regexp.MustCompile(`<button\b[^>]*>\$\{en\?'Test':'Тест'\}</button>`)
	buttons := re.FindAllString(settings, -1)
	if len(buttons) != 1 {
		t.Fatalf("ожидалась одна кнопка «Тест», найдено %d", len(buttons))
	}
	button := buttons[0]
	if !strings.Contains(button, `onclick="openNodeSurvey(`) {
		t.Errorf("кнопка «Тест» не открывает survey: %s", button)
	}
	if strings.Contains(button, "testNodeTunnel(") {
		t.Errorf("кнопка «Тест» всё ещё вызывает старый inline-тест: %s", button)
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
