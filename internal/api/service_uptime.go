package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

type serviceUptime struct {
	State    string `json:"state"`
	Started  int64  `json:"started_at"`
	Seconds  int64  `json:"uptime_sec"`
	Restarts *int   `json:"restarts_24h"`
	Reason   string `json:"reason"`
}

func unknownUptime() serviceUptime { return serviceUptime{State: "unknown", Reason: "unknown"} }

func processUptime(path string, boot, now int64) serviceUptime {
	data, err := os.ReadFile(path)
	// comm may itself contain spaces and closing parentheses. starttime is field 22.
	end := strings.LastIndexByte(string(data), ')')
	fields := strings.Fields(string(data[end+1:]))
	if err != nil || end < 0 || len(fields) < 20 || fields[0] == "Z" || boot <= 0 {
		return unknownUptime()
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 63)
	// Linux procfs USER_HZ on amd64 and arm64 is 100, independent of CONFIG_HZ.
	start := boot + int64(ticks/100)
	if err != nil || start > now {
		return unknownUptime()
	}
	return serviceUptime{State: "active", Started: start, Seconds: now - start, Reason: "unknown"}
}

func (s *Server) serviceUptimes(up int64) map[string]serviceUptime {
	now := time.Now().Unix()
	result := map[string]serviceUptime{"host": unknownUptime(), "panel": unknownUptime(), "xray": unknownUptime()}
	if up <= 0 || up >= now {
		return result
	}
	boot := now - up
	result["host"] = serviceUptime{State: "active", Started: boot, Seconds: up, Reason: "boot"}
	panel := processUptime("/proc/self/stat", boot, now)
	path, version, started := s.resultPath(), s.version, panel.Started
	sample := localUptime.get(func() uptimeSample {
		return collectUptime(boot, now, path, version, started)
	})
	h := sample.history
	host := result["host"]
	host.Restarts = h.bootCount(now, boot)
	result["host"] = host
	if sample.xray.State != "" {
		x := sample.xray
		if x.State == "active" {
			x.Seconds = max(0, now-x.Started)
		}
		result["xray"] = h.service(x, "xray.service", now)
	}
	panel = h.service(panel, "xkit-panel.service", now)
	if sample.updated && sample.path == path && sample.version == version && panel.State == "active" && panel.Reason != "failure" {
		panel.Reason = "update"
	}
	result["panel"] = panel
	return result
}

// Only local OS data is shared. Never hold the lock during I/O.
var localUptime uptimeCache

type uptimeCache struct {
	sync.Mutex
	sample  uptimeSample
	at      time.Time
	loading bool
}
type uptimeSample struct {
	history       uptimeHistory
	xray          serviceUptime
	path, version string
	updated       bool
}

func (c *uptimeCache) get(load func() uptimeSample) uptimeSample {
	c.Lock()
	defer c.Unlock()
	age := time.Since(c.at)
	if !c.loading && age >= 15*time.Second {
		c.loading = true
		go func() {
			sample := load()
			c.Lock()
			defer c.Unlock()
			c.sample, c.at, c.loading = sample, time.Now(), false
		}()
	}
	if age > 30*time.Second {
		return uptimeSample{}
	}
	return c.sample
}

func panelUpdated(path, version string, started int64) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 || started <= 0 {
		return false
	}
	delta := info.ModTime().Unix() - started
	if delta < 0 || delta > 120 || info.ModTime().After(time.Now()) {
		return false
	}
	r, err := panelupdate.ReadUpdateResult(path)
	if err != nil || r.Status != "applied" || r.Restored || r.Error != "" || r.RollbackReason != "" {
		return false
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, after) || after.ModTime() != info.ModTime() {
		return false
	}
	clean := func(v string) string { return strings.TrimPrefix(strings.TrimSpace(v), "v") }
	v, prev := clean(version), clean(r.PreviousVersion)
	channel := panelupdate.ChannelForTag(v)
	return channel != "" && (r.Channel == "" || r.Channel == channel) && clean(r.Version) == v &&
		panelupdate.ChannelForTag(prev) != "" && prev != v && (r.TargetVersion == "" || clean(r.TargetVersion) == v)
}

func xrayUptime(show string, boot, now int64) serviceUptime {
	p := map[string]string{}
	for _, line := range strings.Split(show, "\n") {
		k, v, _ := strings.Cut(line, "=")
		p[k] = v
	}
	if p["LoadState"] != "loaded" {
		return unknownUptime()
	}
	switch p["ActiveState"] {
	case "inactive":
		return serviceUptime{State: "inactive", Reason: "unknown"}
	case "failed":
		return serviceUptime{State: "failed", Reason: "failure"}
	case "active":
		pid, err := strconv.Atoi(p["MainPID"])
		if err == nil && pid > 0 {
			return processUptime("/proc/"+strconv.Itoa(pid)+"/stat", boot, now)
		}
	}
	return unknownUptime()
}

// Command failure, overflow and any warning (including partial journal access)
// invalidate the result. A successful empty query returns a non-nil empty slice.
type uptimeOutput struct {
	data  []byte
	limit int
}

func (w *uptimeOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-len(w.data) {
		return 0, io.ErrShortWrite
	}
	w.data = append(w.data, p...)
	return len(p), nil
}

func uptimeCommand(name string, args ...string) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 100 * time.Millisecond
	out := uptimeOutput{data: []byte{}, limit: 1 << 20}
	cmd.Stdout, cmd.Stderr = &out, &uptimeOutput{}
	if cmd.Run() != nil || ctx.Err() != nil {
		return nil
	}
	return out.data
}

func collectUptime(boot, now int64, path, version string, started int64) uptimeSample {
	show := uptimeCommand("systemctl", "show", "--no-pager", "-p", "MainPID,LoadState,ActiveState", "xray.service")
	sample := uptimeSample{xray: xrayUptime(string(show), boot, now), path: path, version: version, updated: panelUpdated(path, version, started)}
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return sample
	}
	h := &sample.history
	h.boot = strings.ReplaceAll(strings.TrimSpace(string(id)), "-", "")
	// Read one record before the window: a rotated or volatile journal cannot prove zero.
	boundary := "@" + strconv.FormatInt(now-daySeconds-60, 10)
	journal := func(args ...string) []journalEvent {
		flags := []string{"--system", "--no-pager", "-o", "json", "--output-fields=_BOOT_ID,MESSAGE_ID,UNIT"}
		return parseJournal(uptimeCommand("journalctl", append(flags, args...)...))
	}
	if a := journal("-n1", "--until="+boundary, "_PID=1"); len(a) == 1 {
		h.anchor = a[0].Boot
	}
	h.events = journal("-n1025", "--since="+boundary, "_PID=1", "UNIT=xkit-panel.service", "UNIT=xray.service", "MESSAGE_ID="+unitStarted, "MESSAGE_ID="+unitFailed, "MESSAGE_ID="+unitStopping, "+", "_COMM=systemd-journal", "MESSAGE_ID="+journalStarted)
	return sample
}

const (
	daySeconds     = 24 * 60 * 60
	journalStarted = "f77379a8490b408bbe5f6940505a777b"
	unitStarted    = "39f53479d3a045ac8e11786248231fbf"
	unitStopping   = "de5b426a63be47a7b6ac3eaac82e2f6f"
	unitFailed     = "d9b373ed55a64feb8242e02dbe79a49c"
)

type journalEvent struct {
	Boot string `json:"_BOOT_ID"`
	At   int64  `json:"__REALTIME_TIMESTAMP,string"`
	ID   string `json:"MESSAGE_ID"`
	Unit string `json:"UNIT"`
}
type uptimeHistory struct {
	anchor, boot string
	events       []journalEvent
}

func parseJournal(data []byte) []journalEvent {
	if data == nil {
		return nil
	}
	events := []journalEvent{}
	for line := range bytes.Lines(data) {
		var e journalEvent
		if len(events) >= 1024 || json.Unmarshal(line, &e) != nil || e.Boot == "" || e.At <= 0 {
			return nil
		}
		e.At /= 1000000
		if len(events) > 0 && e.At < events[len(events)-1].At {
			return nil
		}
		events = append(events, e)
	}
	return events
}

func (h uptimeHistory) bootCount(now, started int64) *int {
	if h.anchor == "" || h.events == nil {
		return nil
	}
	last, count := h.anchor, 0
	for _, e := range h.events {
		if e.At > now || (e.ID != journalStarted && e.Boot != last) {
			return nil
		}
		if e.Boot != last && e.At > now-daySeconds {
			count++
		}
		last = e.Boot
	}
	if last != h.boot || (count == 0) != (started <= now-daySeconds) {
		return nil
	}
	return &count
}

func (h uptimeHistory) service(u serviceUptime, unit string, now int64) serviceUptime {
	if u.State == "unknown" || h.events == nil {
		return u
	}
	var last, prev journalEvent
	var bootAt int64
	count := 0
	for _, e := range h.events {
		if e.At > now {
			return u
		}
		if e.ID == journalStarted && e.Boot == h.boot && bootAt == 0 && h.anchor != "" && h.anchor != h.boot {
			bootAt = e.At
		}
		if e.Unit != unit {
			continue
		}
		if e.ID == unitStarted && e.At > now-daySeconds {
			count++
		}
		prev, last = last, e
	}
	if u.State == "active" {
		// Do not attribute an old failure or a different process's start to this PID.
		if last.ID == unitStarted && last.Boot == h.boot && last.At >= u.Started-2 && last.At <= u.Started+5 {
			if prev.ID == unitFailed && prev.Boot == last.Boot && last.At-prev.At <= 15 {
				u.Reason = "failure"
			} else if prev.Boot == last.Boot {
				u.Reason = "restart"
			} else if bootAt > 0 && last.At >= bootAt && last.At-bootAt <= 90 {
				u.Reason = "boot"
			}
		} else if u.Started > now-daySeconds || count != 0 {
			return u
		}
	}
	if h.anchor != "" && (count > 0 || u.State == "active" && u.Started <= now-daySeconds) {
		u.Restarts = &count
	}
	return u
}
