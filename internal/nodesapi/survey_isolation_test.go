package nodesapi

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// A failed SSH connection must not trigger the old apply/restore path.
func TestSurveyIsolation(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.UpsertNode(store.Node{ID: "isolated", Host: "127.0.0.1", Port: 443, Tunnel: "ws-tls", TunnelCfg: `{"sni":"localhost"}`, Enabled: true, Health: "up"}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	a := New(st)
	a.XrayAvailable = func() bool { return false }
	if w := surveyPOST(a, "isolated"); w.Code != 200 {
		t.Fatalf("diagnostics depend on production Xray: %d %s", w.Code, w.Body.String())
	}
	body := waitSurvey(t, a, "isolated")
	var d struct {
		Isolated, Done bool
		Best           string
		Results        []struct {
			OK, Skipped bool
			Error       string
		}
	}
	if err = json.Unmarshal([]byte(body), &d); err != nil || !d.Isolated || !d.Done || d.Best != "" || len(d.Results) != 5 || !d.Results[4].Skipped {
		t.Fatal(body)
	}
	for _, r := range d.Results {
		if r.OK || r.Error == "" {
			t.Fatal(r)
		}
	}
	var n int
	if err = st.DB().QueryRow(`SELECT count(*) FROM nodes WHERE id='isolated' AND tunnel='ws-tls' AND tunnel_cfg='{"sni":"localhost"}' AND port=443`).Scan(&n); err != nil || n != 1 {
		t.Fatal("live configuration changed", err)
	}
}

func surveyPOST(a *API, id string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.SurveyStart(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"`+id+`"}`)))
	return w
}

func waitSurvey(t *testing.T, a *API, id string) string {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); SurveyRunning(id); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("comparison stuck")
		}
	}
	w := httptest.NewRecorder()
	a.SurveyStatus(w, httptest.NewRequest("GET", "/?id="+id, nil))
	return w.Body.String()
}

func TestSurveyAdmission(t *testing.T) {
	st := providerStore(t)
	a := New(st)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", filepath.Join(dir, "calls"))
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\necho call >>\"$TRACE\"\nexit 255\n"), 0700); err != nil {
		t.Fatal(err)
	}
	n := store.Node{ID: "admission", Host: "192.0.2.2", SSHPort: 23234, Port: 8443, Tunnel: "ws-tls", Enabled: true, Health: "alive", TunnelCfg: `{"sni":"site.example.org"}`}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	deny := func(reason string) {
		t.Helper()
		w := surveyPOST(a, n.ID)
		if w.Code != 409 || !strings.Contains(w.Body.String(), reason) {
			waitSurvey(t, a, n.ID)
			t.Errorf("want 409 %s before SSH, got %d %s", reason, w.Code, w.Body.String())
		}
	}
	unlock, err := a.LockNodeChange(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	deny("обслуживания")
	unlock()
	if err := st.SetSetting(sitePendingPrefix+n.ID, "pending"); err != nil {
		t.Fatal(err)
	}
	deny("подтвердите результат")
	if err := st.SetSetting(sitePendingPrefix+n.ID, ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ health, cfg string }{{"provisioning", n.TunnelCfg}, {"down", ""}, {"down", "null"}, {"down", "invalid"}} {
		if _, err := st.DB().Exec(`UPDATE nodes SET health=?,tunnel_cfg=? WHERE id=?`, tc.health, tc.cfg, n.ID); err != nil {
			t.Fatal(err)
		}
		deny("установка ноды не подтверждена")
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) || st.GetSetting("survey_"+n.ID, "") != "" {
		t.Error("refused job ran or replaced report")
	}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	if w := surveyPOST(a, n.ID); w.Code != 200 {
		t.Fatalf("configured DOWN must reach SSH: %d %s", w.Code, w.Body.String())
	}
	waitSurvey(t, a, n.ID)
	if _, err := os.Stat(os.Getenv("TRACE")); err != nil {
		t.Fatal("missed strict SSH check", err)
	}
}

func TestSurveyPreflight(t *testing.T) {
	for _, tc := range []struct{ mode, code string }{
		{"ssh", "ssh_unavailable"}, {"missing", "components_unavailable"}, {"badInventory", "components_unavailable"}, {"changed", "node_changed"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			st := providerStore(t)
			a := New(st)
			n := store.Node{ID: "down-" + tc.mode, Host: "192.0.2.2", SSHPort: 23234, Port: 8443, Tunnel: "ws-tls", TunnelCfg: `{"sni":"site.example.org"}`, Health: "down"}
			if err := st.UpsertNode(n); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("TRACE", filepath.Join(dir, "calls"))
			t.Setenv("MODE", tc.mode)
			const ssh = `#!/bin/bash
echo "${@:1:$#-1}" >>"$TRACE"
echo secret-text >&2
export SSH_CONNECTION='192.0.2.1 34567 192.0.2.2 23234'
case "$MODE" in
 ssh) echo secret-text; exit 255;;
 missing) exec /bin/bash -c "${!#}";;
 badInventory) echo "$SSH_CONNECTION"; echo secret-text;;
 changed) while [[ ! -e $TRACE.go ]]; do /bin/sleep .02; done; echo "$SSH_CONNECTION"; echo '[]';;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); err != nil {
				t.Fatal(err)
			}
			if w := surveyPOST(a, n.ID); w.Code != 200 {
				t.Fatal(w.Body.String())
			}
			if tc.mode == "changed" {
				for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
					if _, err := os.Stat(os.Getenv("TRACE")); err == nil {
						break
					}
				}
				if u, err := New(st).LockNodeChange(n.ID); err == nil {
					u()
					t.Error("maintenance acquired during survey")
				}
				if _, err := st.DB().Exec(`UPDATE nodes SET ssh_port=23235 WHERE id=?`, n.ID); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(os.Getenv("TRACE")+".go", nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			body := waitSurvey(t, a, n.ID)
			for _, raw := range []string{body, st.GetSetting("survey_"+n.ID, "")} {
				var rep SurveyReport
				if json.Unmarshal([]byte(raw), &rep) != nil || rep.Running || !rep.Done || !rep.Isolated || rep.Best != "" || rep.Error == "" || rep.ErrorCode != tc.code || strings.Contains(raw, "secret-text") {
					t.Errorf("want %s, got %s", tc.code, raw)
				}
			}
			trace, err := os.ReadFile(os.Getenv("TRACE"))
			if err != nil || strings.Count(string(trace), "\n") != 1 {
				t.Fatalf("want one SSH preflight only: %q, %v", trace, err)
			}
			checkPanelSSH(t, string(trace), "-p 23234", "[192.0.2.2]:23234")
			unlock, err := a.LockNodeChange(n.ID)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
		})
	}
}

func TestIsolatedSurveyAbort(t *testing.T) {
	if os.Getenv("XKIT_SURVEY_NETNS") != "yes" {
		t.Skip("requires private survey namespace")
	}
	for _, tc := range []struct{ mode, code, calls string }{
		{"missingPython", "components_unavailable", "ip"},
		{"unsafe78", "no_safe_probe", "ip"},
		{"changed", "node_changed", "i"}, {"pending", "node_changed", "i"}, {"sshPort", "no_safe_probe", "ip"}, {"lost", "ssh_unavailable", "ip"}, {"port", "no_safe_probe", "ip"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			st := providerStore(t)
			a := New(st)
			n := store.Node{ID: "race-" + tc.mode, Host: "192.0.2.2", SSHPort: 23234, Port: 8443, Tunnel: "ws-tls", TunnelCfg: `{"sni":"site.example.org"}`, Health: "down"}
			if err := st.UpsertNode(n); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("TRACE", filepath.Join(dir, "calls"))
			t.Setenv("MODE", tc.mode)
			const ssh = `#!/bin/bash
if [[ ${!#} == *'ip -j addr show'* ]];then
 printf i >>"$TRACE"
 echo '192.0.2.1 34567 192.0.2.2 23234'; echo '[{"addr_info":[{"scope":"global","local":"2001:db8:20::2"}]}]'; exit
fi
printf p >>"$TRACE"
read -r _
case $MODE in
 port) echo 8443;;
 sshPort) echo 23234;;
 missingPython) exit 127;;
 unsafe78) echo unsafe; exit 78;;
 *) exit 255;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); err != nil {
				t.Fatal(err)
			}
			a.GenKeys = func() (string, string, error) {
				if tc.mode == "changed" {
					if _, err := st.DB().Exec(`UPDATE nodes SET ssh_port=23235 WHERE id=?`, n.ID); err != nil {
						t.Error(err)
					}
				}
				if tc.mode == "pending" {
					if err := st.SetSetting(sitePendingPrefix+n.ID, "pending"); err != nil {
						t.Error(err)
					}
				}
				return "private", "public", nil
			}
			w := httptest.NewRecorder()
			a.SurveyStart(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"`+n.ID+`","family":"both"}`)))
			if w.Code != 200 {
				t.Fatal(w.Body.String())
			}
			body := waitSurvey(t, a, n.ID)
			var rep SurveyReport
			trace, err := os.ReadFile(os.Getenv("TRACE"))
			if err != nil || string(trace) != tc.calls || json.Unmarshal([]byte(body), &rep) != nil || len(rep.Results) != 2*len(SurveyCandidates) || rep.ErrorCode != tc.code || rep.Error == "" || rep.Best != "" {
				t.Errorf("want %s (%s), got %s (%s)", tc.code, tc.calls, body, trace)
			}
		})
	}
}
