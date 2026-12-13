package main

import (
	"os"
	"strings"
	"testing"
)

func TestPanelUpdateUIWaitsForUpdatedVersion(t *testing.T) {
	data, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "async function applyPanelUpdate()")
	end := strings.Index(html[start:], "async function runDoctor()")
	if start < 0 || end < 0 {
		t.Fatal("applyPanelUpdate не найден")
	}
	fn := html[start : start+end]
	if strings.Contains(fn, "setTimeout(()=>location.reload(),4000)") {
		t.Fatal("UI перезагружается вслепую через 4 секунды")
	}
	for _, want := range []string{"BASE+'/api/health'", "String(h.version||'').replace(/^v/,'')===target", "rd.job_id!==d.job_id", "rd.status!=='applied'", "h.commit===rd.commit", "240000"} {
		if !strings.Contains(fn, want) {
			t.Fatalf("ожидание новой версии: нет %q", want)
		}
	}
	if strings.Contains(fn, "~3s") || strings.Contains(fn, "~3с") {
		t.Fatal("UI обещает нереалистичные ~3 секунды")
	}
}

func TestPanelUpdateUIAsyncStages(t *testing.T) {
	data, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "async function applyPanelUpdate()")
	end := strings.Index(html[start:], "async function runDoctor()")
	if start < 0 || end < 0 {
		t.Fatal("applyPanelUpdate не найден")
	}
	fn := html[start : start+end]
	for _, want := range []string{
		"BASE+'/api/system/panel-update/status'",
		"setTimeout(resolve,2000)",
		"st.status==='ready'",
		"скачано и проверено ✓",
		"installPanelUpdate(",
		"BASE+'/api/system/panel-update/install'",
		"st.status==='error'",
		"applyPanelUpdate()",
	} {
		if !strings.Contains(fn, want) {
			t.Fatalf("асинхронный UI: нет %q", want)
		}
	}
}
