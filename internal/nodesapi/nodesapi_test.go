package nodesapi

// Тесты домена нод: срок действия, разбор host:port (IPv6 не должен путаться
// с портом), фолбэк SSH-порта, даунсэмпл истории.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodeExpiry(t *testing.T) {
	// дата приоритетнее дней
	ts, err := NodeExpiry("2027-03-01", 5)
	if err != nil {
		t.Fatalf("date: %v", err)
	}
	if ts == 0 {
		t.Fatal("дата не распознана")
	}
	// дни от сегодня
	ts, err = NodeExpiry("", 3)
	if err != nil || ts == 0 {
		t.Fatalf("days: %v %d", err, ts)
	}
	// бессрочно
	if ts, err := NodeExpiry("", 0); err != nil || ts != 0 {
		t.Fatalf("бессрочно: %v %d", err, ts)
	}
	// мусор
	if _, err := NodeExpiry("01.03.2027", 0); err == nil {
		t.Fatal("невалидная дата должна давать ошибку")
	}
}

func TestParseHostSSHPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
		bad  bool
	}{
		{"1.2.3.4", "1.2.3.4", 22, false},
		{"1.2.3.4:2222", "1.2.3.4", 2222, false},
		{"[2a01:4f8::1]", "2a01:4f8::1", 22, false},
		{"[2a01:4f8::1]:2200", "2a01:4f8::1", 2200, false},
		{"2a01:4f8::1", "2a01:4f8::1", 22, false}, // без скобок — это адрес, не порт
		{"", "", 0, true},
		{"host:0", "", 0, true},
		{"host:70000", "", 0, true},
		{"host:abc", "", 0, true},
	}
	for _, c := range cases {
		host, port, err := ParseHostSSHPort(c.in)
		if c.bad {
			if err == nil {
				t.Errorf("%q: ожидалась ошибка, получено %q:%d", c.in, host, port)
			}
			continue
		}
		if err != nil || host != c.host || port != c.port {
			t.Errorf("%q → %q:%d (%v), want %q:%d", c.in, host, port, err, c.host, c.port)
		}
	}
}

func TestSSHPortFallsBackTo22(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	a := New(st)
	if got := a.SSHPort("10.0.0.1"); got != 22 {
		t.Fatalf("для неизвестной ноды порт %d, want 22", got)
	}
}

func TestDownsampleNodeCaps(t *testing.T) {
	samples := make([]store.NodeSample, 500)
	for i := range samples {
		samples[i] = store.NodeSample{LatencyMs: float64(i)}
	}
	if got := len(DownsampleNode(samples, 200)); got > 200 {
		t.Fatalf("точек %d, want <= 200", got)
	}
	short := samples[:10]
	if got := len(DownsampleNode(short, 200)); got != 10 {
		t.Fatalf("короткий срез обрезан: %d", got)
	}
}

func TestSettingsAndToggleUnknownNode(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	a := New(st) // без инъекций: getNode вернёт nil
	for _, tc := range []struct {
		name string
		call func(w http.ResponseWriter, r *http.Request)
		body string
	}{
		{"settings", a.Settings, `{"id":"nope"}`},
		{"toggle", a.Toggle, `{"id":"nope","enabled":true}`},
	} {
		w := httptest.NewRecorder()
		tc.call(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body)))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: status=%d, want 404", tc.name, w.Code)
		}
	}
	// пустой id → 400
	w := httptest.NewRecorder()
	a.Settings(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("пустой id: status=%d, want 400", w.Code)
	}
}

func TestByTagEmptyReturnsArray(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	a := New(st)
	w := httptest.NewRecorder()
	a.ByTag(w, httptest.NewRequest(http.MethodGet, "/api/nodes/by-tag?tag=x", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
	if body := strings.TrimSpace(w.Body.String()); body != "[]" {
		t.Fatalf("пустой результат должен быть [], получено %q", body)
	}
}

func TestAgentMetricsWithoutInstalledAgent(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ag.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	a := NewDeps(Deps{Store: st, Exec: func(q string, args ...any) error {
		_, err := st.DB().Exec(q, args...)
		return err
	}})
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "Node", Host: "10.0.0.1", Enabled: true}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	// неизвестная нода → 404
	w := httptest.NewRecorder()
	a.AgentMetrics(w, httptest.NewRequest(http.MethodGet, "/api/nodes/agent?id=nope", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("неизвестная нода: status=%d, want 404", w.Code)
	}
	// агент не установлен → честный ответ без похода по SSH
	w = httptest.NewRecorder()
	a.AgentMetrics(w, httptest.NewRequest(http.MethodGet, "/api/nodes/agent?id=n1", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"installed":false`) {
		t.Fatalf("ожидался installed:false, получено %d %s", w.Code, w.Body.String())
	}
}

