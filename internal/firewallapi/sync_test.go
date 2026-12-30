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
	t.Setenv("SSH_CONFIGURED", "port 22")
	t.Setenv("SSH_ERR", "0")
	if err := os.WriteFile(dir+"/sshd", []byte(`#!/bin/sh
[ "$1" = -T ] || exit 1
printf '%s\n' "$SSH_CONFIGURED"
exit "$SSH_ERR"
`), 0700); err != nil {
		t.Fatal(err)
	}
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

func TestSSHReserveBetweenInspections(t *testing.T) {
	for _, tc := range []struct {
		saved, configured, reads string
	}{
		{"22", "port 22\nport 31001\nlistenaddress [::]:31001", "vv"},
		{"31001", "port 22\nport 31001", "vv"},
		{"31000", "port 22\nlistenaddress [::]:31001", "v"},
		{"22", "port 31000\nport 31001", "v"},
	} {
		t.Run(tc.saved+"-"+tc.reads, func(t *testing.T) {
			a, st := newAPI(t)
			if err := st.SetSetting("ssh_port", tc.saved); err != nil {
				t.Fatal(err)
			}
			calls := stub(t, active)
			t.Setenv("SSH_CONFIGURED", tc.configured)
			// Правило появляется со второго чтения и исчезает только после delete.
			if err := os.WriteFile(os.Getenv("PATH")+"/ufw", []byte(`#!/bin/sh
	rule='31001/tcp ALLOW IN Anywhere # XKIT:auto'
	case "$*" in
	  'status verbose')
	    printf '%s' "$STATE"
	    if [ -e "$CALLS.reads" ] && [ ! -e "$CALLS" ]; then echo "$rule"; fi
	    printf v >> "$CALLS.reads" ;;
	  'status numbered') printf 'Status: active\n[ 1] %s\n' "$rule" ;;
	  *) echo "$*" >> "$CALLS" ;;
	esac
`), 0700); err != nil {
				t.Fatal(err)
			}
			needed, state, err := a.sync(true, false)
			reads, readErr := os.ReadFile(os.Getenv("CALLS") + ".reads")
			if err != nil || readErr != nil || string(reads) != tc.reads || calls() != "" || len(needed) != 0 || strings.Contains(state.Status, "31001/tcp") != (tc.reads == "vv") {
				t.Fatalf("sync=%v reads=%q (%v) writes=%q needed=%v status=%q", err, reads, readErr, calls(), needed, state.Status)
			}
		})
	}
}

func TestMultipleSSHPortsRequireManualChanges(t *testing.T) {
	a, st := newAPI(t)
	if err := st.SetSetting("ssh_port", "31000"); err != nil {
		t.Fatal(err)
	}
	calls := stub(t, active+site)
	t.Setenv("SSH_CONFIGURED", "port 22\nport 31001")
	if _, err := st.DB().Exec(`UPDATE awg_server SET port=31001,enabled=1`); err != nil {
		t.Fatal(err)
	}
	if c := a.Checks()[0]; c.Status != "warn" || c.Fixable || !strings.Contains(c.Detail, "SSH") || !strings.Contains(c.Detail, "вручную") {
		t.Error(c)
	}
	for _, sync := range []func() error{a.Init, a.Sync} {
		if err := sync(); err == nil || !strings.Contains(err.Error(), "SSH") || calls() != "" {
			t.Errorf("sync=%v writes=%q", err, calls())
		}
	}
	a.Owner = func(*http.Request) bool { return true }
	w := httptest.NewRecorder()
	a.SyncNow(w, httptest.NewRequest("POST", "/api/firewall/sync", nil))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "SSH") || calls() != "" {
		t.Errorf("%d %s %s", w.Code, w.Body, calls())
	}
}

func TestSSHReserveWithUDP(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "22" }
	if _, err := st.DB().Exec(`UPDATE awg_server SET port=31001,enabled=1`); err != nil {
		t.Fatal(err)
	}
	const rules = active + site + "31001/udp ALLOW IN Anywhere\n31001/udp (v6) ALLOW IN Anywhere (v6)\n"
	calls := stub(t, rules+"31001/tcp ALLOW IN Anywhere # XKIT:auto\n")
	t.Setenv("SSH_CONFIGURED", "port 22\nport 31001")
	if c := a.Checks()[0]; c.Status != "ok" || c.Fixable {
		t.Error(c)
	}
	if _, _, err := a.sync(true, true); err != nil || calls() != "" {
		t.Fatalf("single reserve: %v %s", err, calls())
	}
	t.Setenv("SSH_CONFIGURED", "port 31000\nport 31001")
	for _, tc := range []struct {
		extra string
		ok    bool
	}{
		{"", true},
		{"9203/tcp ALLOW IN Anywhere # XKIT:xhttp\n", true},
		{"31001/tcp ALLOW IN Anywhere # XKIT:xhttp\n", false},
		{"9203/udp ALLOW IN Anywhere # XKIT:auto\n", false},
		{"9203/tcp ALLOW IN Anywhere # XKIT:auto\n", false},
	} {
		t.Setenv("STATE", rules+tc.extra)
		if err := a.Sync(); (err == nil) != tc.ok || calls() != "" {
			t.Errorf("extra=%q: %v %s", tc.extra, err, calls())
		}
	}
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

func TestMissingSSHDBPortKnown(t *testing.T) {
	a, st := newAPI(t)
	if err := st.SetSetting("ssh_port", "41234"); err != nil {
		t.Fatal(err)
	}
	a.Owner = func(*http.Request) bool { return true }
	calls := stub(t, active+site+"9203/tcp ALLOW IN Anywhere # XKIT:auto")
	if !a.Checks()[0].Fixable {
		t.Fatal("expected a repair before losing sshd")
	}
	if err := os.Remove(os.Getenv("PATH") + "/sshd"); err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{httptest.NewRequest("GET", "/api/firewall", nil), httptest.NewRequest("POST", "/api/firewall/sync", nil)} {
		w := httptest.NewRecorder()
		if req.Method == "GET" {
			a.Status(w, req)
		} else {
			a.SyncNow(w, req)
		}
		if w.Code != 503 || !strings.Contains(w.Body.String(), "SSH") || calls() != "" {
			t.Errorf("%s: %d %s %s", req.Method, w.Code, w.Body, calls())
		}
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
func TestDoctorSSHSyncPreservesBoth(t *testing.T) {
	for _, acl := range []string{
		"22/tcp ALLOW IN Anywhere\n22/tcp (v6) ALLOW IN Anywhere (v6)\n31001/tcp ALLOW IN 192.0.2.1 # XKIT:ssh-legacy\n",
		"22/tcp ALLOW IN 192.0.2.1 # XKIT:ssh-fallback-x\n31001/tcp ALLOW IN Anywhere # XKIT:ssh-primary-x\n31001/tcp (v6) ALLOW IN Anywhere (v6) # XKIT:ssh-primary-x\n",
		"22/tcp ALLOW IN Anywhere # XKIT:auto\n31001/tcp ALLOW IN Anywhere # XKIT:auto\n",
	} {
		a, st := newAPI(t)
		a.InstalledSSH = func() string { return "31001" }
		if err := st.SetSetting("ssh_port", "31001"); err != nil {
			t.Fatal(err)
		}
		calls := stub(t, active+site+acl)
		t.Setenv("SSH_CONFIGURED", "port 31001\nport 22")
		for _, sync := range []func() error{a.Init, a.Sync} {
			if err := sync(); err != nil {
				t.Fatal(err)
			}
		}
		a.Owner = func(*http.Request) bool { return true }
		w := httptest.NewRecorder()
		a.SyncNow(w, httptest.NewRequest("POST", "/api/doctor/fix", nil))
		if w.Code != 200 || calls() != "" {
			t.Fatalf("repair=%d %s writes=%q", w.Code, w.Body, calls())
		}
	}
}
