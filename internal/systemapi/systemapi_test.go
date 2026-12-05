package systemapi

// Тесты домена системных версий и перезапуска: логика версий (NGINX2Root,
// разбор версий, hysteria/AWG) и HTTP-контракт restart.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNginxCriticalNoteVersions(t *testing.T) {
	cases := map[string]bool{
		"1.24.0": true, "1.30.6": true, "1.30.7": false, "1.31.8": true, "1.31.9": false, "1.28.0": true,
	}
	for v, want := range cases {
		got := NginxCriticalNote(v) != ""
		if got != want {
			t.Errorf("nginx %s: critical=%v, want %v", v, got, want)
		}
	}
	// патченные сборки из кастомных репозиториев не должны считаться уязвимыми
	for _, v := range []string{"1.31.9-custom", "1.30.7+deb"} {
		if NginxCriticalNote(v) != "" {
			t.Errorf("nginx %s: ложное «УЯЗВИМ»", v)
		}
	}
	// неполные версии: пустой/rc patch трактуется как 0 → уязвим
	for _, v := range []string{"1.31.", "1.31.rc"} {
		if NginxCriticalNote(v) == "" {
			t.Errorf("nginx %s: ожидалось предупреждение", v)
		}
	}
}

func TestVersionNum(t *testing.T) {
	cases := map[string]int{"9": 9, "9-custom": 9, "": 0, "rc": 0, "30": 30, "0": 0}
	for s, want := range cases {
		if got := VersionNum(s); got != want {
			t.Errorf("VersionNum(%q)=%d, want %d", s, got, want)
		}
	}
}

func TestExtractVer(t *testing.T) {
	cases := map[string]string{
		"nginx/1.30.7":          "1.30.7",
		"Xray 26.11.9 (go1.24)": "26.11.9",
		"hysteria 2.14.0":       "2.14.0",
		// поведение сохранено как было: поле с префиксом 'v' не распознаётся
		// (косметика standalone-версии hysteria; при переносе не меняем)
		"hysteria-server v2.14.0": "hysteria-server v2.14.0",
		"":                        "",
	}
	for in, want := range cases {
		if got := ExtractVer(in); got != want {
			t.Errorf("ExtractVer(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestHysteriaComponentFallsBackToXray(t *testing.T) {
	// на тестовой машине standalone hysteria-server обычно нет; если есть —
	// проверяем только имя компонента, иначе версия наследуется от xray.
	c := HysteriaComponent("26.11.9", "26.12.0")
	if c.Name == "" {
		t.Fatal("пустое имя компонента")
	}
	if strings.HasPrefix(c.Name, "hysteria2 (via xray)") {
		if c.Current != "26.11.9" || c.Latest != "26.12.0" || c.Update {
			t.Fatalf("наследование версии xray сломано: %+v", c)
		}
	}
}

func newAPI(t *testing.T) (*API, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "system.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return New(Deps{Store: st, Version: "test-1.0"}), st
}

func TestRestartRejectsUnknownService(t *testing.T) {
	a, _ := newAPI(t)
	w := httptest.NewRecorder()
	a.Restart(w, httptest.NewRequest(http.MethodPost, "/api/system/restart", strings.NewReader(`{"service":"db"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", w.Code)
	}
}

func TestRestartPanelAcksAndLogs(t *testing.T) {
	a, st := newAPI(t)
	var mu sync.Mutex
	var got []string
	a.systemctl = func(unit string) { // без реального systemd
		mu.Lock()
		got = append(got, unit)
		mu.Unlock()
	}
	w := httptest.NewRecorder()
	a.Restart(w, httptest.NewRequest(http.MethodPost, "/api/system/restart", strings.NewReader(`{"service":"panel"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"restarting":"panel"`) {
		t.Fatalf("тело ответа: %s", w.Body.String())
	}
	ev, err := st.RecentEvents(5)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	if len(ev) == 0 {
		t.Fatal("событие о перезапуске не записано")
	}
	msg, _ := ev[0]["message"].(string)
	if !strings.Contains(msg, "panel") {
		t.Fatalf("событие не о panel: %q", msg)
	}
	// отложенный перезапуск идёт в горутине — ждём подтверждения инъекции
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != "xkit-panel" {
		t.Fatalf("systemctl вызван с %v, want [xkit-panel]", got)
	}
}

func TestRestartAllOrderAndXrayHooks(t *testing.T) {
	a, _ := newAPI(t)
	// горутина рестарта пишет юниты, тест их читает — под мьютексом (race-детектор)
	var mu sync.Mutex
	var units []string
	a.systemctl = func(unit string) {
		mu.Lock()
		units = append(units, unit)
		mu.Unlock()
	}
	xrayCalls := 0
	a.RestartXray = func() {
		mu.Lock()
		xrayCalls++
		mu.Unlock()
	}
	w := httptest.NewRecorder()
	a.Restart(w, httptest.NewRequest(http.MethodPost, "/api/system/restart", strings.NewReader(`{"service":"all"}`)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"restarting":"all"`) {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		mu.Lock()
		n := len(units)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if xrayCalls != 1 {
		t.Fatalf("restartXray вызван %d раз, want 1", xrayCalls)
	}
	if len(units) < 2 || units[0] != "nginx" || units[1] != "xkit-panel" {
		t.Fatalf("порядок рестартов: %v, want [nginx xkit-panel]", units)
	}
}

func TestVersionsShape(t *testing.T) {
	a, _ := newAPI(t)
	w := httptest.NewRecorder()
	a.Versions(w, httptest.NewRequest(http.MethodGet, "/api/system/versions", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{`"nginx"`, `"xray"`, `"xkit-panel"`, `"checked_at"`, "test-1.0"} {
		if !strings.Contains(body, want) {
			t.Errorf("в ответе нет %s: %s", want, body)
		}
	}
}
