package firewallapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
)

const active = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
const httpRule = "80/tcp ALLOW IN Anywhere\n80/tcp (v6) ALLOW IN Anywhere (v6)\n"
const site = httpRule + "443/tcp ALLOW IN Anywhere\n443/tcp (v6) ALLOW IN Anywhere (v6)\n"
const udpRule = "443/udp ALLOW IN Anywhere\n443/udp (v6) ALLOW IN Anywhere (v6)\n"

func stub(t *testing.T, status string) func() string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("STATE", status)
	t.Setenv("CALLS", dir+"/log")
	if err := os.WriteFile(dir+"/ufw", []byte(`#!/bin/sh
if [ "$1" = status ];then printf '%s\n' "$STATE"; exit "${STATUS_ERR:-0}";fi
echo "$*" >> "$CALLS"
`), 0700); err != nil {
		t.Fatal(err)
	}
	return func() string { b, _ := os.ReadFile(dir + "/log"); return string(b) }
}

func TestSyncNowRequiresOwner(t *testing.T) {
	a, _ := newAPI(t)
	calls := stub(t, active+site)
	w := httptest.NewRecorder()
	a.SyncNow(w, httptest.NewRequest("POST", "/api/firewall/sync", nil))
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"ok":false`) || calls() != "" {
		t.Fatalf("%d %s %s", w.Code, w.Body, calls())
	}
}

func TestBrokenDBStopsSync(t *testing.T) {
	for _, table := range []string{"inbounds", "awg_server", "settings"} {
		t.Run(table, func(t *testing.T) {
			a, st := newAPI(t)
			calls := stub(t, active+site)
			if _, err := st.DB().Exec("DROP TABLE " + table); err != nil {
				t.Fatal(err)
			}
			if a.Init() == nil || a.Sync() == nil {
				t.Fatal("DB failure ignored")
			}
			for _, check := range a.Checks() {
				if check.Status == "ok" || check.Fixable {
					t.Fatal(check)
				}
			}
			a.Owner = func(*http.Request) bool { return true }
			post := httptest.NewRecorder()
			a.SyncNow(post, httptest.NewRequest("POST", "/api/firewall/sync", nil))
			if post.Code < 400 || !strings.Contains(post.Body.String(), `"ok":false`) {
				t.Fatal(post.Body)
			}
			w := httptest.NewRecorder()
			a.Status(w, httptest.NewRequest("GET", "/api/firewall", nil))
			var body struct {
				OK    bool
				Error string
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code < 400 || body.OK || body.Error == "" || calls() != "" {
				t.Errorf("%d %s %s", w.Code, w.Body, calls())
			}
		})
	}
}

func TestOwnerSyncChecksSite(t *testing.T) {
	a, st := newAPI(t)
	if err := st.SetSetting("ssh_port", "22"); err != nil {
		t.Fatal(err)
	}
	a.Owner = func(*http.Request) bool { return true }
	for _, tc := range []struct {
		name, status   string
		commandErr, ok bool
	}{
		{"active", active + site, false, true}, {"inactive", "Status: inactive", false, false}, {"failed", active + site, true, false},
		{"wrong-port", active + "80/tcp ALLOW IN Anywhere\n8443/tcp ALLOW IN Anywhere", false, false},
		{"denied", active + "80/tcp DENY IN Anywhere\n" + site, false, false},
		{"restricted", active + "443/tcp ALLOW IN 192.0.2.1\n80/tcp ALLOW IN Anywhere", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := st.DB().Exec(`DELETE FROM events`); err != nil {
				t.Fatal(err)
			}
			calls := stub(t, tc.status)
			if tc.commandErr {
				t.Setenv("STATUS_ERR", "1")
			}
			w := httptest.NewRecorder()
			a.SyncNow(w, httptest.NewRequest("POST", "/api/firewall/sync", nil))
			var body struct {
				OK    bool
				Error string
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || (w.Code == 200) != tc.ok || body.OK != tc.ok || (body.Error == "") != tc.ok {
				t.Errorf("%d %s", w.Code, w.Body)
			}
			if tc.name != "wrong-port" && calls() != "" {
				t.Error(calls())
			}
			events, err := st.RecentEvents(1)
			if err != nil || len(events) != 1 || (events[0]["severity"] == "ok") != tc.ok {
				t.Errorf("events: %v %v", events, err)
			}
		})
	}
}

func TestDoctorFirewallChecksAndRepair(t *testing.T) {
	a, st := newAPI(t)
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE awg_server SET port=443,enabled=1`); err != nil {
		t.Fatal(err)
	}
	doctor := doctorapi.New(doctorapi.Deps{UFWChecks: a.Checks, SyncFirewall: a.SyncNow})
	for _, tt := range []struct {
		name, rules                      string
		summary, httpOK, httpsOK, repair bool
	}{
		{"UDP absent", active + site, false, true, true, true},
		{"HTTPS absent", active + httpRule + udpRule + "8443/tcp ALLOW IN Anywhere", false, true, false, true},
		{"HTTPS restricted", active + httpRule + udpRule + "443/tcp ALLOW IN 192.0.2.1", false, true, false, false},
		{"inactive", "Status: inactive", false, false, false, false},
		{"unknown", "Status: active\n" + site, false, false, false, false},
		{"shared", active + site + udpRule, true, true, true, false},
		{"IPv6 missing", active + httpRule + "443/udp ALLOW IN Anywhere\n443/tcp ALLOW IN Anywhere", false, true, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := stub(t, tt.rules)
			checks := doctor.UFWChecks()
			if len(checks) != 3 {
				t.Fatal(checks)
			}
			for i, id := range []string{"ufw", "ufw-http", "ufw-https"} {
				c := checks[i]
				if c.ID != id || (c.Status == "ok") != []bool{tt.summary, tt.httpOK, tt.httpsOK}[i] || c.Fixable != (i == 0 && tt.repair) || c.FixLabel == "Включить" {
					t.Error(c)
				}
			}
			if calls() != "" {
				t.Fatal("diagnosis wrote rules")
			}
			post := func() int {
				w := httptest.NewRecorder()
				doctor.Fix(w, httptest.NewRequest("POST", "/api/doctor/fix", strings.NewReader(`{"id":"ufw"}`)))
				return w.Code
			}
			a.Owner = nil
			if post() != 403 || calls() != "" {
				t.Fatal("repair without session")
			}
			a.Owner = func(*http.Request) bool { return true }
			if (post() == 200) != tt.summary || (calls() != "") != tt.repair {
				t.Fatalf("repair/readback calls: %s", calls())
			}
		})
	}
}

func TestSyncRequiresKnownSSHPort(t *testing.T) {
	for _, tc := range []struct{ saved, installed string }{
		{}, {"22", "41234"}, {"41234", "22"}, {"0", ""}, {"", "65536"}, {"+22", ""},
	} {
		t.Run(tc.saved+"-"+tc.installed, func(t *testing.T) {
			a, st := newAPI(t)
			if tc.saved != "" {
				if err := st.SetSetting("ssh_port", tc.saved); err != nil {
					t.Fatal(err)
				}
			}
			a.InstalledSSH = func() string { return tc.installed }
			calls := stub(t, active+site+"41234/tcp ALLOW IN Anywhere # XKIT:auto")
			for _, sync := range []func() error{a.Init, a.Sync} {
				if err := sync(); err == nil || !strings.Contains(err.Error(), "SSH") {
					t.Errorf("expected SSH error, got %v", err)
				}
			}
			if c := a.Checks()[0]; c.Status != "warn" || c.Fixable || !strings.Contains(c.Detail, "SSH") {
				t.Fatal(c)
			}
			a.Owner = func(*http.Request) bool { return true }
			w := httptest.NewRecorder()
			a.SyncNow(w, httptest.NewRequest("POST", "/api/firewall/sync", nil))
			if w.Code != 503 || !strings.Contains(w.Body.String(), "SSH") || calls() != "" {
				t.Fatalf("%d %s %s", w.Code, w.Body, calls())
			}
		})
	}
}

func TestInstalledSSHPortCannotBeCleaned(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "41234" }
	calls := stub(t, active+site+"41234/tcp ALLOW IN Anywhere # XKIT:auto")
	if err := a.Init(); err != nil || calls() != "" {
		t.Fatalf("install port ignored: %v %s", err, calls())
	}
	if err := st.SetSetting("ssh_port", "41235"); err != nil {
		t.Fatal(err)
	}
	if err := a.Init(); err == nil || !strings.Contains(err.Error(), "SSH") || calls() != "" {
		t.Fatalf("stale DB: %v %s", err, calls())
	}
}
