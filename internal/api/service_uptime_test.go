package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestServiceUptimeContract(t *testing.T) {
	w := httptest.NewRecorder()
	new(Server).sysstatsHandler(w, httptest.NewRequest("GET", "/api/sysstats", nil))
	var body struct{ Uptime map[string]map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"host", "xray", "panel"} {
		u := body.Uptime[name]
		if len(u) != 5 {
			t.Fatalf("%s fields: %v", name, u)
		}
		for _, k := range []string{"state", "started_at", "uptime_sec", "restarts_24h", "reason"} {
			if _, ok := u[k]; !ok {
				t.Fatal(k)
			}
		}
		if name != "xray" && (u["state"] != "active" || u["started_at"].(float64) <= 0) {
			t.Fatal(name, u)
		}
	}
}
func TestServiceUptimeHistory(t *testing.T) {
	now := int64(200000)
	x := serviceUptime{State: "active", Started: 199990, Reason: "unknown"}
	events := []journalEvent{
		{At: 110000, Boot: "a", ID: unitStarted, Unit: "xray.service"},
		{At: 120000, Boot: "b", ID: journalStarted},
		{At: 120001, Boot: "b", ID: unitStarted, Unit: "xray.service"},
		{At: 130000, Boot: "b", ID: journalStarted},
		{At: 199987, Boot: "b", ID: unitFailed, Unit: "xray.service"},
		{At: 199990, Boot: "b", ID: unitStarted, Unit: "xray.service"},
	}
	h := uptimeHistory{anchor: "a", boot: "b", events: events}
	if n := h.bootCount(now, 120000); n == nil || *n != 1 {
		t.Fatal(n)
	}
	got := h.service(x, "xray.service", now)
	if got.Restarts == nil || *got.Restarts != 2 || got.Reason != "failure" {
		t.Fatal(got)
	}
	first := x
	first.Started = 120001
	if got := (uptimeHistory{anchor: "a", boot: "b", events: events[:3]}).service(first, "xray.service", now); got.Reason != "boot" {
		t.Fatal(got)
	}
	events[4].At = 150000
	if h.service(x, "xray.service", now).Reason != "restart" {
		t.Fatal("stale failure")
	}
	h.anchor = ""
	if h.service(x, "xray.service", now).Restarts != nil || h.bootCount(now, 120000) != nil {
		t.Fatal("partial journal")
	}
	if (uptimeHistory{}).service(x, "xray.service", now) != x {
		t.Fatal("missing journal")
	}
}

func TestServiceUptimeUpdate(t *testing.T) {
	file := t.TempDir() + "/result"
	now := time.Now().Unix()
	for _, tc := range []struct {
		prev, version, status string
		start                 int64
		want                  bool
	}{
		{"unknown", "2.0.0", "applied", now - 10, false},
		{"1.0.0", "2.0.0", "applied", now - 10, true},
		{"", "2.0.0", "applied", now - 10, false},
		{"2.0.0", "2.0.0", "applied", now - 10, false},
		{"1.0.0", "2.0.0", "failed", now - 10, false},
		{"1.0.0", "2.0.1", "applied", now - 10, false},
		{"1.0.0", "2.0.0", "applied", now + 5, false},
		{"1.0.0", "2.0.0", "applied", now - 900, false},
	} {
		data, _ := json.Marshal(map[string]string{"previous_version": tc.prev, "version": tc.version, "status": tc.status})
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		if panelUpdated(file, "2.0.0", tc.start) != tc.want {
			t.Error(tc)
		}
	}
}

func TestServiceUptimeCache(t *testing.T) {
	var c uptimeCache
	block := make(chan struct{})
	defer close(block)
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() { c.get(func() uptimeSample { <-block; return uptimeSample{} }) })
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("poll blocked")
	}
}
func TestServiceUptimeSystemd(t *testing.T) {
	if u := xrayUptime("LoadState=loaded\nActiveState=failed", 10, 20); u.State != "failed" || u.Reason != "failure" {
		t.Fatal(u)
	}
	if u := xrayUptime("LoadState=not-found\nActiveState=inactive", 10, 20); u.State != "unknown" {
		t.Fatal(u)
	}
	if parseJournal([]byte(strings.Repeat("{}\n", 1025))) != nil {
		t.Fatal("invalid history")
	}
}
func TestServiceUptimeStable(t *testing.T) {
	// Empty successful query with verified prior coverage differs from command failure.
	h := uptimeHistory{anchor: "a", boot: "a", events: parseJournal([]byte{})}
	x := serviceUptime{State: "active", Started: 10, Reason: "unknown"}
	if n := h.bootCount(200000, 1); n == nil || *n != 0 {
		t.Fatal(n)
	}
	if n := h.service(x, "xray.service", 200000).Restarts; n == nil || *n != 0 {
		t.Fatal(n)
	}
	if parseJournal(nil) != nil {
		t.Fatal("command failure")
	}
}
func TestServiceUptimeJournal(t *testing.T) {
	line := `{"_BOOT_ID":"a","__REALTIME_TIMESTAMP":"123456789000","UNIT":"xray.service","MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf"}` + "\n"
	ev := parseJournal([]byte(line))
	if len(ev) != 1 || ev[0].At != 123456 || ev[0].ID != unitStarted {
		t.Fatal(ev)
	}
	if parseJournal([]byte(strings.Repeat(line, 1025))) != nil {
		t.Fatal("truncated history")
	}
	h := uptimeHistory{anchor: "a", boot: "a", events: ev}
	x := serviceUptime{State: "active", Started: 123456, Reason: "unknown"}
	if n := h.service(x, "xray.service", 123456+daySeconds).Restarts; n == nil || *n != 0 {
		t.Fatal(n)
	}
}
func TestServiceUptimeCommand(t *testing.T) {
	if string(uptimeCommand("printf", "ok")) != "ok" || uptimeCommand("false") != nil || uptimeCommand("sh", "-c", "printf warning >&2") != nil || uptimeCommand("yes") != nil {
		t.Fatal("unsafe command output")
	}
}
