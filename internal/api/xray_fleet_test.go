package api

import (
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/xray"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

const fleetURL = "/api/system/xray-fleet"
const fleetID = "0c13b4f33c0c8e4269d1c015a523eaa2"

func fleetFixture(t *testing.T) (*Server, func(*http.Request)) {
	t.Helper()
	t.Setenv("XKIT_DB", t.TempDir()+"/panel.db")
	s, admin := newAPITestServer(t)
	seedMixedReleases(t, "XTLS/Xray-core", []githubRelease{{Tag: "26.12.22"}, {Tag: "26.12.23", Prerelease: true}, {Tag: "26.11.9"}})
	for _, id := range []string{"c", "a", "b"} {
		if err := s.store.UpsertNode(store.Node{ID: id, Name: "Node " + id, Host: id + ".example.org", SSHPort: 31234, TunnelCfg: "private-fixture", Enabled: id != "b"}); err != nil {
			t.Fatal(err)
		}
	}
	return s, admin
}

func fleetPreview(t *testing.T, s *Server, admin func(*http.Request)) string {
	t.Helper()
	w := serveAdmin(t, s, "GET", "/api/system/xray-versions", "", admin)
	var resp struct {
		Fleet struct {
			Revision string
			Nodes    []struct {
				ID, Name string
				Enabled  bool
			}
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Fleet.Revision == "" || len(resp.Fleet.Nodes) != 3 {
		t.Fatal("missing fleet preview")
	}
	for i, id := range []string{"a", "b", "c"} {
		n := resp.Fleet.Nodes[i]
		if n.ID != id || n.Name != "Node "+id || n.Enabled != (id != "b") {
			t.Fatal("wrong node snapshot")
		}
	}
	for _, v := range []string{".example.org", "31234", "private-fixture"} {
		if strings.Contains(w.Body.String(), v) {
			t.Fatal("exposed internal fields")
		}
	}
	return resp.Fleet.Revision
}

func fleetBody(rev, ver string) string {
	return fmt.Sprintf(`{"job_id":%q,"version":%q,"revision":%q,"confirm":true}`, fleetID, ver, rev)
}

func TestXrayFleetGuard(t *testing.T) {
	s, admin := fleetFixture(t)
	rev := fleetPreview(t, s, admin)
	good := fleetBody(rev, "26.11.9")
	post := func(body string, login func(*http.Request), want int) *httptest.ResponseRecorder {
		t.Helper()
		w := serveAdmin(t, s, "POST", fleetURL, body, login)
		if w.Code != want {
			t.Fatalf("want %d got %d", want, w.Code)
		}
		return w
	}
	post(good, nil, 401)
	post(good, func(r *http.Request) { admin(r); r.Header.Set("Origin", "https://other.invalid") }, 403)
	post(good, func(r *http.Request) { admin(r); r.Header.Set("Authorization", "Bearer invalid") }, 403)
	for _, bad := range []string{fleetBody(rev, "26.12.23"), fleetBody(rev, "26.5.1"), fleetBody(rev, "1.2.3;"), strings.Replace(good, "true", "false", 1), strings.Replace(good, fleetID, "x", 1), good + "{}", `{"confirm":true,` + good[1:], `{"host":"elsewhere",` + good[1:]} {
		post(bad, admin, 400)
	}
	unlock, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	post(good, admin, 409)
	unlock()
	if _, err = s.store.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id='a'`); err != nil {
		t.Fatal(err)
	}
	post(good, admin, 409)
	if w := serveAdmin(t, s, "GET", fleetURL, "", admin); w.Code != 404 {
		t.Fatalf("unexpected job: %d", w.Code)
	}
}

func TestXrayFleetPreview(t *testing.T) {
	s, admin := fleetFixture(t)
	rev := fleetPreview(t, s, admin)
	if rev != fleetPreview(t, s, admin) {
		t.Fatal("read invalidated another tab")
	}
	if _, err := s.store.DB().Exec(`UPDATE nodes SET ssh_port=31235 WHERE id='a'`); err != nil {
		t.Fatal(err)
	}
	if rev == fleetPreview(t, s, admin) {
		t.Fatal("endpoint change not detected")
	}
}
func waitFleet(t *testing.T, s *Server, admin func(*http.Request), status string, states ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		w := serveAdmin(t, s, "GET", fleetURL+"?job_id="+fleetID, "", admin)
		var j fleetJob
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &j) != nil || j.ID != fleetID || j.Version != "26.11.9" {
			t.Fatal("wrong receipt")
		}
		if !j.Done {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		actual := []string{}
		for _, v := range j.Steps {
			actual = append(actual, v.State)
		}
		if j.Status != status || !slices.Equal(actual, states) || !j.Steps[0].Master || j.Steps[1].ID != "a" || j.Steps[3].ID != "c" {
			t.Fatalf("unexpected result %v", j)
		}
		return
	}
	t.Fatal("job didn't finish")
}

func TestXrayFleetSequence(t *testing.T) {
	s, admin := fleetFixture(t)
	body := fleetBody(fleetPreview(t, s, admin), "26.11.9")
	entered, proceed := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-proceed:
		default:
			close(proceed)
		}
	}()
	var calls []string
	s.fleet.run = func(n fleetNode, version string) string {
		calls = append(calls, n.ID)
		if version != "26.11.9" {
			return "failed"
		}
		if n.ID == "" {
			close(entered)
			<-proceed
			return "current"
		}
		return "updated"
	}
	post := func(path, b string) int { return serveAdmin(t, s, "POST", path, b, admin).Code }
	w := serveAdmin(t, s, "POST", fleetURL, body, admin)
	var start fleetJob
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &start) != nil || start.Status != "pending" || start.Done || start.ID != fleetID {
		t.Fatalf("start response: %d %s", w.Code, w.Body)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("master never started")
	}
	if post(fleetURL, body) != 409 || post("/api/nodes/update", `{"id":"missing","component":"xray"}`) != 409 || post("/api/system/update", `{"component":"xray","version":"invalid"}`) != 409 {
		t.Fatal("another update allowed")
	}
	if unlock, err := panelUpdateAcquireLock(); err == nil {
		unlock()
		t.Fatal("recovery lock not held")
	}
	if w := serveAdmin(t, s, "GET", fleetURL+"?job_id=foreign", "", admin); w.Code != 404 {
		t.Fatal("foreign job")
	}
	close(proceed)
	waitFleet(t, s, admin, "applied", "current", "updated", "disabled", "updated")
	if !slices.Equal(calls, []string{"", "a", "c"}) {
		t.Fatalf("wrong order %q", calls)
	}
	if post(fleetURL, body) != 409 {
		t.Fatal("accepted old confirmation")
	}
	if unlock, err := panelUpdateAcquireLock(); err != nil {
		t.Fatal(err)
	} else {
		unlock()
	}
}
func TestXrayFleetStop(t *testing.T) {
	for _, failure := range []string{"master", "rolled_back", "unconfirmed", "panic", "changed", "disabled", "busy"} {
		t.Run(failure, func(t *testing.T) {
			s, admin := fleetFixture(t)
			attempts := 0
			s.fleet.run = func(n fleetNode, _ string) string {
				attempts++
				if n.ID == "" {
					switch failure {
					case "master":
						return "failed"
					case "changed":
						if _, err := s.store.DB().Exec(`UPDATE nodes SET host='different.example' WHERE id='a'`); err != nil {
							panic(err)
						}
					case "disabled":
						if _, err := s.store.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id='a'`); err != nil {
							panic(err)
						}
					}
					return "updated"
				}
				if failure == "panic" {
					panic("sensitive local output")
				}
				return failure
			}
			if failure == "busy" {
				u, e := s.nodesAPI().LockNodeChange("a")
				if e != nil {
					t.Fatal(e)
				}
				defer u()
			}
			w := serveAdmin(t, s, "POST", fleetURL, fleetBody(fleetPreview(t, s, admin), "26.11.9"), admin)
			if w.Code != 202 {
				t.Fatal(w.Code)
			}
			first, second, want := "updated", failure, 2
			switch failure {
			case "master":
				first, second, want = "failed", "waiting", 1
			case "changed", "disabled":
				second, want = "changed", 1
			case "busy":
				second, want = "failed", 1
			case "panic":
				second = "unconfirmed"
			}
			waitFleet(t, s, admin, "error", first, second, "disabled", "waiting")
			if attempts != want {
				t.Fatalf("attempts %d vs %d", attempts, want)
			}
		})
	}
}

func TestXrayFleetAmbiguousTarget(t *testing.T) {
	s, admin := fleetFixture(t)
	if _, err := s.store.DB().Exec(`UPDATE nodes SET host='A.example.org' WHERE id='b'`); err != nil {
		t.Fatal(err)
	}
	w := serveAdmin(t, s, "GET", "/api/system/xray-versions", "", admin)
	var resp map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp["stable"] == nil || resp["fleet"] != nil {
		t.Fatal("ambiguous host could target a disabled node")
	}
}
func TestXrayFleetWorker(t *testing.T) {
	s, _ := fleetFixture(t)
	// The test transport only observes the already-validated target. No network or daemon.
	dir := t.TempDir()
	stub := `#!/bin/bash
[[ " $* " == *" -p 31234 "* && " $* " == *"StrictHostKeyChecking=yes"* && " $* " == *"root@a.example.org "* && "${!#}" == *systemd-run* ]] || exit 255
case "$RESULT" in
 ok) echo 'updated 26.11.9';;
 old) echo 'current 26.12.22';;
 lost) echo 'updated 26.11.9';exit 255;;
 rollback) echo 'XKIT_FLEET_ROLLED_BACK' >&2;exit 1;;
 broken) echo 'inspect service' >&2;exit 73;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	p, err := s.fleetPlan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ out, want string }{{"ok", "updated"}, {"old", "unconfirmed"}, {"lost", "unconfirmed"}, {"rollback", "rolled_back"}, {"broken", "unconfirmed"}} {
		t.Setenv("RESULT", tc.out)
		if got := s.runFleetStep(p.Nodes[0], "26.11.9"); got != tc.want {
			t.Fatalf("%s: %s vs %s", tc.out, got, tc.want)
		}
	}
}
func TestXrayFleetMasterReadiness(t *testing.T) {
	s, _ := fleetFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	core := startRestartableXray(t, addr)
	defer core.Close()
	s.xray, err = xray.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer s.xray.Close()
	old, hook := xrayUpdateRun, reconcileXrayHook
	defer func() { xrayUpdateRun, reconcileXrayHook = old, hook }()
	reply := "current 26.11.9\n"
	xrayUpdateRun = func(script string) (string, string, error) {
		if !strings.Contains(script, "systemd-run") || !strings.Contains(script, "fleet=1\n") {
			t.Fatal("wrong runner")
		}
		return reply, "", nil
	}
	called := 0
	reconcileXrayHook = func() { called++ }
	if state := s.runFleetStep(fleetNode{}, "26.11.9"); state != "current" || called != 0 {
		t.Fatal(state, called)
	}
	reply = "updated 26.11.9\n"
	if state := s.runFleetStep(fleetNode{}, "26.11.9"); state != "updated" || called != 1 {
		t.Fatal(state, called)
	}
	if err = s.store.UpsertInbound(store.Inbound{Tag: "missing", Protocol: "vless", Port: 18321, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if state := s.runFleetStep(fleetNode{}, "26.11.9"); state != "unconfirmed" || called != 2 {
		t.Fatal("accepted missing inbound", state, called)
	}
}

func TestXrayFleetNoBetaFallback(t *testing.T) {
	s, admin := fleetFixture(t)
	for _, list := range [][]githubRelease{nil, {{Tag: "26.11.9", Prerelease: true}, {Tag: "26.11.9"}}} {
		seedMixedReleases(t, "XTLS/Xray-core", list)
		w := serveAdmin(t, s, "POST", fleetURL, fleetBody(fleetPreview(t, s, admin), "26.11.9"), admin)
		if w.Code != 400 {
			t.Fatalf("accepted missing or conflicting release metadata: %d", w.Code)
		}
	}
}
