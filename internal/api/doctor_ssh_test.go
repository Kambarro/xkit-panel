package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/masterssh"
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

const doctorSSHPath = "/api/doctor/ssh"

func TestDoctorSSHOwner(t *testing.T) {
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	t.Setenv("PATH", t.TempDir())
	bearer := createKeyNamed(t, s, owner, "doctor-ssh", "full")
	h := s.APIKeyAuth(s.auth.Require("/login", s.Router()), s.Router())
	for _, method := range []string{"GET", "POST"} {
		for _, tc := range []struct {
			name string
			want int
			edit func(*http.Request)
		}{
			{"anonymous", 401, func(r *http.Request) { r.Header.Del("Cookie") }},
			{"token", 403, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+bearer); r.Header.Del("Cookie") }},
			{"mixed", 403, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+bearer) }},
			{"foreign", 403, func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }},
		} {
			r := migrationRequest(`{}`)
			r.URL.Path = doctorSSHPath
			r.Method = method
			owner(r)
			tc.edit(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Errorf("%s %s: %d", method, tc.name, w.Code)
			}
		}
	}
	w := serveAdmin(t, s, "GET", doctorSSHPath, "", owner)
	var data map[string]any
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data) != 4 || data["state"] != "unknown" || data["key"] != "" || data["peer"] != "" || data["port"] != float64(0) {
		t.Fatalf("missing port: %d %s", w.Code, w.Body)
	}
	if _, err := s.store.DB().Exec(`DELETE FROM sessions`); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, doctorSSHPath, strings.NewReader("{}"))
		owner(r)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://example.com")
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != 401 && w.Code != 403 {
			t.Errorf("revoked %s: %d", method, w.Code)
		}
	}
}

func doctorSSHFixture(t *testing.T) (*Server, func(*http.Request), *masterssh.View, *securityapi.Fail2banState) {
	t.Helper()
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	t.Setenv("PATH", t.TempDir())
	if err := s.store.SetSetting("ssh_port", "31001"); err != nil {
		t.Fatal(err)
	}
	oldApply := doctorSSHApply
	doctorSSHApply = func(context.Context, masterssh.View) error {
		t.Error("unexpected migration")
		return errors.New("not authorized")
	}
	t.Cleanup(func() { doctorSSHApply = oldApply })
	oldFile, oldInspect, oldF2B := doctorSSHPortFile, doctorSSHInspect, doctorSSHF2B
	t.Cleanup(func() { doctorSSHPortFile, doctorSSHInspect, doctorSSHF2B = oldFile, oldInspect, oldF2B })
	v := masterssh.View{State: "legacy", Port: 31001, Peer: "192.0.2.81", Stamp: "private-evidence"}
	f := securityapi.Fail2banState{SSHPort: 31001, Protected: true, PortMatch: true, Enabled: true, Running: true, ServiceActive: true, JailActive: true, Actions: []securityapi.Fail2banAction{{Name: "nftables-multiport", Port: "31001,22", TCP: true}}}
	doctorSSHPortFile = func() string { return "31001" }
	doctorSSHInspect = func(ctx context.Context, p int) (masterssh.View, error) {
		if p != 31001 {
			t.Errorf("wrong port: %d", p)
		}
		return v, nil
	}
	doctorSSHF2B = func(context.Context, *store.Store) securityapi.Fail2banState { return f }
	return s, owner, &v, &f
}

func TestDoctorSSHChecks(t *testing.T) {
	s, owner, v, f := doctorSSHFixture(t)
	for _, tc := range []struct {
		state, status string
		fix           bool
	}{
		{"legacy", "warn", true}, {"ready", "ok", false}, {"manual", "info", false}, {"pending", "info", false}, {"unknown", "unknown", false},
	} {
		v.State = tc.state
		w := serveAdmin(t, s, "GET", "/api/doctor", "", owner)
		var rows []DoctorCheck
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil || strings.Contains(w.Body.String(), v.Peer) || strings.Contains(w.Body.String(), v.Stamp) {
			t.Fatalf("unsafe doctor response for %s: %d", v.State, w.Code)
		}
		seen := map[string]int{}
		for _, c := range rows {
			if c.ID == "ssh_primary" || c.ID == "ssh_fallback" {
				seen[c.ID]++
				if c.Status != tc.status || c.Fixable != (tc.fix && c.ID == "ssh_fallback") || c.Key != "" || c.Repairable {
					t.Errorf("%s: %+v", v.State, c)
				}
			}
		}
		if seen["ssh_primary"] != 1 || seen["ssh_fallback"] != 1 {
			t.Errorf("%s: %v", v.State, seen)
		}
	}
	v.State = "legacy"
	for _, blocked := range []bool{false, true} {
		f.Protected = !blocked
		r := httptest.NewRequest("GET", "/api/doctor", nil)
		owner(r)
		if !blocked {
			r.Header.Set("Authorization", "Bearer fixture")
		}
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		var rows []DoctorCheck
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil {
			t.Fatal(w.Code)
		}
		count := 0
		for _, c := range rows {
			if c.ID == "ssh_fallback" {
				count++
				if c.Fixable || c.Status != "warn" {
					t.Fatal(c)
				}
			}
		}
		if count != 1 {
			t.Fatal("missing diagnostic")
		}
	}
	for _, id := range []string{"ssh_primary", "ssh_fallback"} {
		s.doctorLast.Store(&doctorSnapshot{TS: time.Now().Unix(), Checks: []DoctorCheck{{ID: id, Fixable: true, Status: "warn", Key: "obsolete"}}})
		w := serveAdmin(t, s, "POST", "/api/doctor/fix", fmt.Sprintf(`{"id":%q,"confirm":true,"key":"obsolete"}`, id), owner)
		if w.Code != 409 {
			t.Fatalf("generic repair admitted for %s: %d", id, w.Code)
		}
	}
}

func TestDoctorSSHPreview(t *testing.T) {
	s, owner, v, f := doctorSSHFixture(t)
	preview := func(want string, allowed bool) {
		t.Helper()
		w := serveAdmin(t, s, "GET", doctorSSHPath, "", owner)
		var d struct {
			State, Peer, Key string
			Port             int
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || d.State != want || (d.Key != "") != allowed || allowed && (d.Peer != v.Peer || d.Port != v.Port || d.Key == v.Stamp) || strings.Contains(w.Body.String(), v.Stamp) && v.Stamp != "" {
			t.Errorf("allowed=%v: %s", allowed, w.Body)
		}
	}
	preview("legacy", true)
	f.Protected = false
	f.RepairBlock = "f2b_pending"
	preview("legacy", true)
	f.CurrentlyBanned = 1
	preview("legacy", false)
	f.CurrentlyBanned = 0
	f.RepairBlock = "f2b_nft"
	preview("legacy", false)
	f.Protected = true
	f.RepairBlock = ""
	good := f.Actions
	f.Actions = append(f.Actions, securityapi.Fail2banAction{Name: "other", Port: "22", TCP: true})
	preview("legacy", false)
	f.Actions = good
	f.Banned = []string{v.Peer}
	preview("legacy", false)
	f.Banned = nil
	for _, action := range []securityapi.Fail2banAction{{Name: "nftables", TCP: true, Port: "31001"}, {Name: "nftables", TCP: true, Port: "31001,220"}, {Name: "nftables", TCP: false, Port: "22,31001"}, {Name: "other", TCP: true, Port: "22,31001"}} {
		f.Actions = []securityapi.Fail2banAction{action, {Name: "other", TCP: true, Port: "22"}}
		preview("legacy", false)
	}
	f.Actions = good
	f.SSHPort = 22
	preview("legacy", false)
	f.SSHPort = 31001
	for _, state := range []string{"ready", "pending", "manual", "unknown"} {
		v.State = state
		preview(state, false)
	}
	v.State = "legacy"
	v.Stamp = ""
	preview("legacy", false)
	doctorSSHInspect = func(context.Context, int) (masterssh.View, error) {
		t.Fatal("unexpected inspect")
		return masterssh.View{}, nil
	}
	for _, pair := range [][2]string{{"31001", ""}, {"31001", "31002"}, {"", "31001"}, {"22", "22"}, {"0", "0"}, {"65536", "65536"}, {"031001", "031001"}} {
		doctorSSHPortFile = func() string { return pair[0] }
		if err := s.store.SetSetting("ssh_port", pair[1]); err != nil {
			t.Fatal(err)
		}
		preview("unknown", false)
	}
}
func sshBody(t *testing.T, s *Server, owner func(*http.Request)) string {
	t.Helper()
	w := serveAdmin(t, s, "GET", doctorSSHPath, "", owner)
	var v struct {
		Key, Peer string
		Port      int
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Key == "" {
		t.Fatalf("no preview %d %s", w.Code, w.Body)
	}
	return fmt.Sprintf(`{"confirm":true,"key":%q,"port":%d,"peer":%q}`, v.Key, v.Port, v.Peer)
}

func sshPost(t *testing.T, s *Server, owner func(*http.Request), body string, want int) string {
	t.Helper()
	r := migrationRequest(body)
	r.URL.Path = doctorSSHPath
	owner(r)
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("expected %d, got %d: %s", want, w.Code, w.Body)
	}
	if want != 202 {
		return ""
	}
	var d map[string]string
	if json.Unmarshal(w.Body.Bytes(), &d) != nil || d["status"] != "pending" || d["kind"] != "ssh" || d["id"] != "@ssh" || d["job_id"] == "" || d["job_id"] == d["id"] {
		t.Fatalf("receipt: %s", w.Body)
	}
	return d["job_id"]
}

func TestDoctorSSHConfirm(t *testing.T) {
	s, owner, v, f := doctorSSHFixture(t)
	body := sshBody(t, s, owner)
	for _, bad := range []string{`{}`, strings.Replace(body, "true", "false", 1), strings.Replace(body, `"confirm"`, `"x":1,"confirm"`, 1), body + `{}`, strings.Replace(body, `"key"`, `"key":"other","key"`, 1)} {
		sshPost(t, s, owner, bad, 400)
	}
	sshPost(t, s, func(r *http.Request) { owner(r); r.Header.Del("Origin") }, body, 403)
	sshPost(t, s, func(r *http.Request) { owner(r); r.Header.Set("Content-Type", "text/plain") }, body, 415)
	for _, bad := range []string{strings.Replace(body, "31001", "31002", 1), strings.Replace(body, v.Peer, "192.0.2.82", 1), strings.Replace(body, `"key":"`, `"key":"wrong`, 1)} {
		sshPost(t, s, owner, bad, 409)
	}
	other := httptest.NewRecorder()
	if !s.auth.Login(other, httptest.NewRequest("POST", "/login", nil), "admin", "pass12345") {
		t.Fatal("second login")
	}
	sshPost(t, s, func(r *http.Request) { r.AddCookie(other.Result().Cookies()[0]) }, body, 409)
	for id, offer := range s.doctorSSH.offers {
		offer.until = time.Now().Add(-time.Second)
		s.doctorSSH.offers[id] = offer
	}
	sshPost(t, s, owner, body, 409)
	expired := body
	body = sshBody(t, s, owner)
	sshPost(t, s, owner, expired, 409)
	v.Stamp = "new"
	sshPost(t, s, owner, body, 409)
	body = sshBody(t, s, owner)
	f.Protected = false
	sshPost(t, s, owner, body, 409)
	f.Protected = true
	body = sshBody(t, s, owner)
	v.Peer = "192.0.2.82"
	sshPost(t, s, owner, body, 409)
	body = sshBody(t, s, owner)
	if err := s.store.SetSetting("ssh_port", "22"); err != nil {
		t.Fatal(err)
	}
	sshPost(t, s, owner, body, 409)
}

func TestDoctorSSHReceipt(t *testing.T) {
	s, owner, v, _ := doctorSSHFixture(t)
	body := sshBody(t, s, owner)
	// A background GET on another device must not invalidate this owner's confirmation.
	other := httptest.NewRecorder()
	if !s.auth.Login(other, httptest.NewRequest("POST", "/login", nil), "admin", "pass12345") {
		t.Fatal("second login")
	}
	second := func(r *http.Request) { r.AddCookie(other.Result().Cookies()[0]) }
	if sshBody(t, s, second) == body {
		t.Fatal("same confirmation across sessions")
	}
	release, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	sshPost(t, s, owner, body, 409)
	release()
	started := make(chan struct{})
	finish := make(chan struct{})
	doctorSSHApply = func(ctx context.Context, view masterssh.View) error {
		if view != *v {
			return errors.New("wrong view")
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) < 299*time.Second {
			return errors.New("short timeout")
		}
		close(started)
		select {
		case <-finish:
		case <-ctx.Done():
			return ctx.Err()
		}
		v.State = "ready"
		v.Stamp = "new"
		return nil
	}
	job := sshPost(t, s, owner, body, 202)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no migration")
	}
	status := func(id, want string, done bool) {
		t.Helper()
		w := serveAdmin(t, s, "GET", "/api/nodes/apply-status?id=%40ssh&job_id="+id, "", owner)
		var d map[string]any
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &d) != nil || d["status"] != want || d["done"] != done || d["id"] != "@ssh" || want != "unknown" && (d["kind"] != "ssh" || d["job_id"] != id) {
			t.Errorf("status: %d %s", w.Code, w.Body)
		}
	}
	status(job, "pending", false)
	status("old", "unknown", false)
	if release, err := panelUpdateAcquireLock(); err == nil {
		release()
		t.Error("maintenance lock lost")
	}
	sshPost(t, s, owner, body, 409)
	close(finish)
	pollApplyDone(t, "@ssh")
	status(job, "applied", true)
	v.State = "legacy"
	sshPost(t, s, owner, body, 409)
	if release, err := panelUpdateAcquireLock(); err != nil {
		t.Fatal(err)
	} else {
		release()
	}
}

func TestDoctorSSHReadback(t *testing.T) {
	s, owner, v, _ := doctorSSHFixture(t)
	for _, state := range []string{"pending", "manual", "unknown", "legacy", "wrong-peer", "failed"} {
		v.State = "legacy"
		body := sshBody(t, s, owner)
		doctorSSHApply = func(context.Context, masterssh.View) error {
			v.State = state
			switch state {
			case "wrong-peer":
				v.State = "ready"
				v.Peer = "192.0.2.43"
			case "failed":
				return errors.New("private-evidence 192.0.2.43")
			}
			return nil
		}
		job := sshPost(t, s, owner, body, 202)
		failed, msg := pollApplyDone(t, "@ssh")
		if !failed || msg == "" || strings.Contains(msg, "private-evidence") || strings.Contains(msg, "192.0.2.") || migrationJobStatus("@ssh", job)["status"] != "error" {
			t.Errorf("%s: %v %q", state, failed, msg)
		}
	}
}
func TestDoctorSSHSessionRevokedDuringPreview(t *testing.T) {
	s, owner, v, _ := doctorSSHFixture(t)
	doctorSSHInspect = func(context.Context, int) (masterssh.View, error) {
		if _, err := s.store.DB().Exec(`DELETE FROM sessions`); err != nil {
			t.Fatal(err)
		}
		return *v, nil
	}
	w := serveAdmin(t, s, "GET", doctorSSHPath, "", owner)
	if w.Code != 403 || strings.Contains(w.Body.String(), v.Peer) || len(s.doctorSSH.offers) != 0 {
		t.Errorf("revoked session received a preview: %d", w.Code)
	}
}
