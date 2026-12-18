package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/tgproxy"
)

func snapshotURL(reads ...string) string {
	return "/api/panel-snapshot?" + url.Values{"read": reads}.Encode()
}

func TestPanelSnapshot(t *testing.T) {
	s, admin := newAPITestServer(t)
	path := snapshotURL("settings?key=auto_rollback_enabled", "backup", "clients/activity", "sysstats")
	rec := serveAdmin(t, s, "GET", path, "", admin)
	var resp struct {
		Results []struct {
			Status int
			Body   json.RawMessage
		}
	}
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || len(resp.Results) != 4 {
		t.Fatalf("snapshot: HTTP %d: %s", rec.Code, rec.Body)
	}
	for i, want := range []int{200, 503, 200, 200} {
		if resp.Results[i].Status != want {
			t.Errorf("item %d: want %d got %d", i, want, resp.Results[i].Status)
		}
	}
	if !strings.Contains(string(resp.Results[0].Body), `"value":"1"`) || string(resp.Results[1].Body) != "null" || !strings.Contains(string(resp.Results[2].Body), `"clients"`) || !strings.Contains(string(resp.Results[3].Body), `"uptime"`) {
		t.Error("incorrect JSON bodies or order")
	}
}

func TestPanelSnapshotAuth(t *testing.T) {
	s, admin := newAPITestServer(t)
	s.SetAPIPrefix("/prefix")
	inner := http.StripPrefix("/prefix", s.Router())
	h := s.APIKeyAuth(s.auth.Require("/prefix/login", inner), inner)
	for _, scope := range []string{"", "read", "full"} {
		var key string
		if scope != "" {
			key = createKeyNamed(t, s, admin, "snapshot-"+scope, scope)
		}
		for _, cookie := range []bool{false, true} {
			r := httptest.NewRequest("GET", "/prefix"+snapshotURL("mtu"), nil)
			want := 401
			if cookie {
				admin(r)
				want = 200
			}
			if scope != "" {
				r.Header.Set("Authorization", "Bearer "+key)
				want = 403
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("scope=%q cookie=%v status %d want %d", scope, cookie, w.Code, want)
			}
		}
	}
}

func TestPanelSnapshotAllowlist(t *testing.T) {
	s, admin := newAPITestServer(t)
	for _, read := range []string{
		"dashboard", "sysstats", "setup-status", "nodes",
		"nodes/quality/all?period=24h", "mtu", "clients", "clients/activity",
		"balancer", "squads", "inbounds", "amnezia",
		"tgproxy", "firewall", "routing/exclude-apps", "routing/mode",
		"system/bbr", "bot", "backup", "settings?key=expert_mode",
		"settings?key=auto_rollback_enabled", "settings?key=rollback_timeout_sec", "metrics?network=recent",
	} {
		if s.snapshotHandler(read) == nil {
			t.Errorf("missing %s", read)
		}
	}
	for _, period := range []string{"5m", "15m", "1h", "6h", "12h", "24h", "7d", "30d"} {
		for _, prefix := range []string{"metrics?period=", "metrics?network=1&period="} {
			if s.snapshotHandler(prefix+period) == nil {
				t.Errorf("missing %s%s", prefix, period)
			}
		}
	}
	for _, bad := range []string{
		"", "/api/dashboard", "/dashboard", "api/dashboard",
		"dashboard?", "dashboard#", "dashboard/../mtu", "%64ashboard",
		"https://example.org", "apikeys", "backup/download", "server/info",
		"webhook", "system/versions", "system/panel-update", "panel-snapshot?read=mtu",
		"settings", "settings?key=tg_token", "settings?key=expert_mode&key=secret", "settings?key=expert_mode%26key=secret",
		"nodes/quality/all", "nodes/quality/all?period=1h", "clients/activity?x=1", "metrics",
		"metrics?network=1", "metrics?network=recent&period=1h", "metrics?period=1h&network=1", "metrics?period=1h&period=7d",
		"metrics?period=90d",
	} {
		rec := serveAdmin(t, s, "GET", snapshotURL("mtu", bad), "", admin)
		if rec.Code != 400 || strings.Contains(rec.Body.String(), "results") {
			t.Errorf("accepted %q: %d", bad, rec.Code)
		}
	}
	for _, query := range []string{"", "read=mtu&other=1", "read=mtu&read=%ZZ", "read=mtu;read=apikeys", strings.Repeat("read=mtu&", 12) + "read=mtu"} {
		if rec := serveAdmin(t, s, "GET", "/api/panel-snapshot?"+query, "", admin); rec.Code != 400 {
			t.Errorf("query %q: %d", query, rec.Code)
		}
	}
	if rec := serveAdmin(t, s, "GET", snapshotURL(strings.Repeat("x", 2048)), "", admin); rec.Code != 414 {
		t.Errorf("long query: %d", rec.Code)
	}
	if rec := serveAdmin(t, s, "POST", snapshotURL("mtu"), "", admin); rec.Code != 405 {
		t.Errorf("post: %d", rec.Code)
	}
}

func TestPanelSnapshotFullBatch(t *testing.T) {
	s, admin := newAPITestServer(t)
	for _, k := range []string{"tg_token", "webhook_secret"} {
		if err := s.store.SetSetting(k, "snapshot-canary-1234"); err != nil {
			t.Fatal(err)
		}
	}
	path := snapshotURL("dashboard", "metrics?network=recent", "settings?key=expert_mode", "setup-status", "nodes", "nodes/quality/all?period=24h", "clients", "balancer", "squads", "inbounds", "amnezia", "bot")
	rec := serveAdmin(t, s, "GET", path, "", admin)
	var resp struct{ Results []snapshotResult }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || len(resp.Results) != 12 || strings.Contains(rec.Body.String(), "snapshot-canary") {
		t.Fatalf("bad full batch: HTTP %d", rec.Code)
	}
	for i, v := range resp.Results {
		if v.Status != 200 {
			t.Errorf("read %d: status %d", i, v.Status)
		}
	}
}

func TestPanelSnapshotGuard(t *testing.T) {
	s, admin := newAPITestServer(t)
	for _, alter := range []func(*http.Request){
		func(r *http.Request) {
			*r = *r.WithContext(context.WithValue(r.Context(), apiKeyCtxKey{}, &apiKeyPrincipal{Scope: "full"}))
		},
		func(r *http.Request) {
			r.Header.Add("Authorization", "")
			r.Header.Add("Authorization", "bearer xk_test_test")
		},
	} {
		w := serveAdmin(t, s, "GET", snapshotURL("mtu"), "", func(r *http.Request) { admin(r); alter(r) })
		if w.Code != 403 {
			t.Errorf("unexpected access: %d", w.Code)
		}
	}
	if _, err := s.store.DB().Exec(`UPDATE admins SET must_change=1`); err != nil {
		t.Fatal(err)
	}
	if w := serveAdmin(t, s, "GET", snapshotURL("mtu"), "", admin); w.Code != 403 {
		t.Error("password change bypass")
	}
}

func TestPanelSnapshotColdProxy(t *testing.T) {
	s := &Server{tgMgr: new(tgproxy.Manager), tgTunnel: new(tgproxy.Tunnel)}
	ghCache.Lock()
	old := ghCache.m
	ghCache.m = nil
	ghCache.Unlock()
	defer func() { ghCache.Lock(); ghCache.m = old; ghCache.Unlock() }()
	w := httptest.NewRecorder()
	s.snapshotTGProxy(w, httptest.NewRequest("GET", "/api/tgproxy", nil))
	if w.Code != 503 {
		t.Errorf("cold proxy: %d", w.Code)
	}
}

func TestPanelSnapshotWorkerErrors(t *testing.T) {
	jobs := []snapshotJob{
		{"json", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"conflict"}`))
		}},
		{"panic", func(w http.ResponseWriter, r *http.Request) { panic("private detail") }},
		{"large", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`[]`))
			w.Write(make([]byte, snapshotMaxBody))
		}},
		{"bad", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{`)) }},
		{"plain", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "1234", 503) }},
	}
	got := runSnapshot(context.Background(), jobs)
	for i, want := range []int{409, 500, 413, 502, 503} {
		if got[i].Status != want || (i != 0 && got[i].Body != nil) {
			t.Errorf("item %d: %+v", i, got[i])
		}
	}
	if string(got[0].Body) != `{"error":"conflict"}` {
		t.Error("lost JSON error")
	}
}

func TestPanelSnapshotDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	wait := make(chan struct{})
	defer close(wait)
	jobs := make([]snapshotJob, 12)
	var calls atomic.Int32
	for i := range jobs {
		jobs[i] = snapshotJob{string(rune('a' + i)), func(w http.ResponseWriter, r *http.Request) { calls.Add(1); <-wait; w.Write([]byte(`true`)) }}
	}
	done := make(chan []snapshotResult, 1)
	go func() { done <- runSnapshot(ctx, jobs) }()
	select {
	case got := <-done:
		if calls.Load() != 4 {
			t.Errorf("active handlers: %d", calls.Load())
		}
		for _, item := range got {
			if item.Status != 504 || item.Body != nil {
				t.Errorf("timeout: %+v", item)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("deadline ignored")
	}
}

func TestPanelSnapshotDuplicateReads(t *testing.T) {
	var calls atomic.Int32
	job := snapshotJob{"mtu", func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.Write([]byte(`[1]`)) }}
	got := runSnapshot(context.Background(), []snapshotJob{job, job, job})
	if calls.Load() != 1 || len(got) != 3 {
		t.Fatalf("calls=%d results=%d", calls.Load(), len(got))
	}
	for _, item := range got {
		if item.Status != 200 || string(item.Body) != `[1]` {
			t.Error("lost duplicate")
		}
	}
}

func TestPanelSnapshotLoad(t *testing.T) {
	s, admin := newAPITestServer(t)
	h := s.Router()
	path := snapshotURL("mtu", "setup-status", "nodes", "clients/activity", "settings?key=expert_mode", "metrics?network=recent", "clients", "balancer", "squads", "inbounds", "amnezia", "bot")
	const batches = 24
	done := make(chan bool, batches)
	for range batches {
		go func() {
			r := httptest.NewRequest("GET", path, nil)
			admin(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var resp struct{ Results []snapshotResult }
			ok := w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &resp) == nil && len(resp.Results) == 12
			for _, v := range resp.Results {
				ok = ok && v.Status == 200
			}
			done <- ok
		}()
	}
	for range batches {
		if !<-done {
			t.Error("failed concurrent batch")
		}
	}
}
