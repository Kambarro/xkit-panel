package doctorapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func agentDoctor(t *testing.T) *API {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	st, err := store.Open(filepath.Join(t.TempDir(), "doctor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.UpsertNode(store.Node{ID: "edge", Name: "Test", Host: "127.0.0.1", SSHPort: 31234, Enabled: true, Health: "down"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(store.Node{ID: "off", Name: "Off", Host: "127.0.0.2", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	return New(Deps{Store: st, AgentToken: func(string) string { return "fixture-token" }})
}

func agentResults(t *testing.T, a *API) map[string]Check {
	t.Helper()
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	checks := a.Checks()
	var health string
	if err := a.Store.DB().QueryRow(`SELECT health FROM nodes WHERE id='edge'`).Scan(&health); err != nil || health != "down" {
		t.Fatal("doctor changed node health")
	}
	data, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"fixture-token", "raw-response", "curl", "X-Agent-Token", "JSON unmarshal"} {
		if strings.Contains(string(data), leak) || strings.Contains(logs.String(), leak) {
			t.Error("sensitive response or parser diagnostics exposed")
		}
	}
	got := map[string]Check{}
	for _, c := range checks {
		if id, ok := strings.CutPrefix(c.ID, "node_Test_"); ok {
			if _, exists := got[id]; exists {
				t.Errorf("duplicate %q", id)
			}
			got[id] = c
		}
	}
	return got
}

func TestDoctorAgentLegacySSH(t *testing.T) {
	a := agentDoctor(t)
	if got := agentResults(t, a); len(got) != 0 {
		t.Error("reported an SSH probe without an SSH dependency")
	}
	calls := 0
	a.SSH = func(host, script string) (string, error) {
		calls++
		if host != "127.0.0.1" {
			t.Error("wrong host")
		}
		if calls == 1 {
			return "raw-response", errors.New(script)
		}
		return `[{"id":"ufw","status":"ok"},{"id":"disk","name":"Диск","status":"error","detail":"Нет места"}]`, nil
	}
	got := agentResults(t, a)
	if len(got) != 1 || got["ssh"].Name != "Test: SSH" || got["ssh"].Status != "error" {
		t.Error("SSH failure must not report an agent result")
	}
	got = agentResults(t, a)
	if calls != 2 || len(got) != 3 || got["ssh"].Status != "ok" || got["agent"].Name != "Test: агент" || got["agent"].Status != "ok" || got["disk"].Status != "error" || got["disk"].Detail != "Нет места" {
		t.Error("expected SSH and agent success, disk failure and no legacy UFW")
	}
}

func TestDoctorAgentNodeSession(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	a := agentDoctor(t)
	a.SSH = func(string, string) (string, error) {
		t.Error("unexpected fallback to host-only SSH")
		return "", errors.New("unexpected fallback")
	}
	a.SSHNode = func(_ store.Node, script string) (string, error) {
		return `[{"id":"disk","status":"ok"}]`, errors.New(script)
	}
	if got := agentResults(t, a); len(got) != 1 || got["ssh"].Status != "error" {
		t.Error("failed SSH must discard even a valid payload")
	}
	for _, tc := range []struct {
		name   string
		code   int
		marker string
		paths  int
	}{
		{"healthy", 200, "", 1},
		{"redirect", 302, "XKIT_DOCTOR_HTTP_ERROR", 1},
		{"unauthorized", 401, "XKIT_DOCTOR_HTTP_ERROR", 1},
		{"unavailable", 503, "XKIT_DOCTOR_HTTP_ERROR", 1},
		{"refused", 0, "XKIT_DOCTOR_CURL_ERROR", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.URL.Path != "/doctor" || r.Header.Get("X-Agent-Token") != "fixture-token" {
					t.Error("wrong request")
				}
				w.WriteHeader(tc.code)
				w.Write([]byte(`[{"id":"xray","name":"Xray","status":"ok"}]`))
			}))
			defer srv.Close()
			a.AgentPort = srv.Listener.Addr().(*net.TCPAddr).Port
			if tc.code == 0 {
				srv.Close()
			}
			sessions, paths := 0, 0
			a.NodePaths = func(string, string) (string, string) { paths++; return "ok", "test" }
			a.SSHNode = func(n store.Node, script string) (string, error) {
				sessions++
				if !n.Enabled || n.Host != "127.0.0.1" || n.ID != "edge" || n.SSHPort != 31234 || !strings.Contains(script, "--max-time 8") {
					t.Fatal("wrong target or timeout")
				}
				cmd := exec.Command("/bin/sh", "-c", script)
				cmd.Env = []string{"PATH=" + filepath.Dir(curl), "HOME=" + t.TempDir()}
				out, err := cmd.CombinedOutput()
				if err != nil || tc.marker != "" && strings.TrimSpace(string(out)) != tc.marker {
					t.Error("agent failure must return only the marker and exit zero")
				}
				return string(out), err
			}
			got := agentResults(t, a)
			if sessions != 1 || paths != tc.paths || int(hits.Load()) != tc.paths || got["ssh"].Status != "ok" {
				t.Errorf("sessions=%d paths=%d hits=%d SSH=%s", sessions, paths, hits.Load(), got["ssh"].Status)
			}
			if tc.code == 200 {
				if got["agent"].Status != "ok" || got["xray"].Status != "ok" {
					t.Error("valid agent response lost")
				}
			} else if got["agent"].Status != "error" || got["xray"].ID != "" {
				t.Error("accepted a failed agent request")
			}
		})
	}
}

func TestDoctorAgentCheckingWithError(t *testing.T) {
	a := agentDoctor(t)
	calls := 0
	a.SSHNode = func(store.Node, string) (string, error) {
		calls++
		return `[{"id":"probe","status":"checking"},{"id":"disk","status":"error","detail":"Нет места"}]`, nil
	}
	got := agentResults(t, a)
	if calls != 1 || got["ssh"].Status != "ok" || got["agent"].Status != "ok" || got["probe"].Status != "checking" || got["disk"].Status != "error" || got["disk"].Detail != "Нет места" {
		t.Fatalf("calls=%d checks=%+v", calls, got)
	}
}

func TestDoctorAgentRejectsInvalidResponse(t *testing.T) {
	a := agentDoctor(t)
	for _, tc := range []struct{ name, response string }{
		{"blank", " \n"}, {"html", "<html>raw-response</html>"}, {"null", "null"}, {"empty", "[]"},
		{"empty item", "[{}]"}, {"partial", `[{"id":"disk","status":"ok"},null]`},
		{"bad status", `[{"id":"disk","status":"raw-response"}]`},
		{"duplicate", `[{"id":"disk","status":"checking"},{"id":"disk","status":"error"}]`},
		{"spoofed paths", `[{"id":"paths","status":"checking"}]`},
		{"checking with token", `[{"id":"disk","status":"checking","detail":"fixture-token"}]`},
		{"spoofed SSH", `[{"id":"ssh","status":"ok"}]`},
		{"spoofed agent", `[{"id":"agent","status":"ok"}]`},
		{"reflected token", `[{"id":"disk","status":"ok","detail":"fixture-token"}]`},
		{"reflected command", `[{"id":"disk","status":"ok","name":"curl -s -H X-Agent-Token"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.SSHNode = func(store.Node, string) (string, error) { return tc.response, nil }
			got := agentResults(t, a)
			if len(got) != 2 || got["ssh"].Status != "ok" || got["agent"].Status != "warn" {
				t.Error("invalid response must leave only successful SSH and an agent warning")
			}
		})
	}
}
