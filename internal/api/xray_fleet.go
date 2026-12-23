package api

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/xrayupdate"
)

// A revision binds confirmation to the actual SSH targets, not just their count.
type fleetNode struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	host    string
	port    int
}

type fleetPlan struct {
	Revision string      `json:"revision"`
	Nodes    []fleetNode `json:"nodes"`
}

type fleetTracker struct {
	mu    sync.Mutex
	epoch string
	last  fleetJob
	gate  sync.RWMutex
	run   func(fleetNode, string) string
}

func (s *Server) fleetPlan(ctx context.Context) (*fleetPlan, error) {
	nodes, err := s.store.AllNodesFullContext(ctx)
	if err != nil {
		return nil, err
	}
	p := &fleetPlan{Nodes: make([]fleetNode, 0, len(nodes))}
	hosts := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		host := strings.ToLower(n.Host)
		if other, found := hosts[host]; found && (other || n.Enabled) {
			return nil, fmt.Errorf("неоднозначный адрес ноды")
		}
		if n.ID == "" || n.Enabled && (host == "" || n.SSHPort < 1 || n.SSHPort > 65535) {
			return nil, fmt.Errorf("не заданы параметры ноды")
		}
		hosts[host] = n.Enabled
		p.Nodes = append(p.Nodes, fleetNode{ID: n.ID, Name: n.Name, Enabled: n.Enabled, host: n.Host, port: n.SSHPort})
	}
	slices.SortFunc(p.Nodes, func(a, b fleetNode) int { return strings.Compare(a.ID, b.ID) })
	s.fleet.mu.Lock()
	if s.fleet.epoch == "" {
		s.fleet.epoch = randHex(16)
	}
	epoch := s.fleet.epoch
	s.fleet.mu.Unlock()
	h := sha256.New()
	fmt.Fprintln(h, epoch)
	for _, n := range p.Nodes {
		fmt.Fprintf(h, "%q %q %t %q %d\n", n.ID, n.Name, n.Enabled, n.host, n.port)
	}
	p.Revision = fmt.Sprintf("%x", h.Sum(nil))
	return p, nil
}

type fleetStep struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Master bool   `json:"master"`
	State  string `json:"state"`
}

type fleetJob struct {
	ID      string      `json:"job_id"`
	Version string      `json:"version"`
	Status  string      `json:"status"`
	Done    bool        `json:"done"`
	Steps   []fleetStep `json:"steps"`
}

var fleetIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (s *Server) xrayFleetStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOwnerSession(w, r) {
		return
	}
	s.fleet.mu.Lock()
	job := s.fleet.last
	s.fleet.mu.Unlock()
	q := r.URL.Query()
	if job.ID == "" || (q.Has("job_id") && (len(q["job_id"]) != 1 || q.Get("job_id") != job.ID)) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, job)
}

func (s *Server) startXrayFleet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOwnerJSON(w, r) {
		return
	}
	var req struct {
		Version  string `json:"version"`
		Revision string `json:"revision"`
		Confirm  bool   `json:"confirm"`
		ID       string `json:"job_id"`
	}
	err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 4096), &req, json.RejectUnknownMembers(true))
	if err != nil || !req.Confirm || !fleetIDPattern.MatchString(req.ID) || req.Revision == "" || !validVersion(req.Version) || len(req.Version) > 64 {
		http.Error(w, "Подтвердите версию и список серверов", 400)
		return
	}
	// Manual updates may select beta builds. Fleet operations require a positive stable listing.
	stable, beta := xrayReleaseChoices()
	if !slices.Contains(stable, req.Version) || slices.Contains(beta, req.Version) {
		http.Error(w, "Стабильная версия не подтверждена", 400)
		return
	}
	if !s.fleet.gate.TryLock() {
		http.Error(w, "Идёт другое обновление", 409)
		return
	}
	release, err := panelupdate.AcquireFleetJob(restoreDBPath())
	if err != nil {
		s.fleet.gate.Unlock()
		http.Error(w, "Идёт обслуживание панели", 409)
		return
	}
	unlock := func() { release(); s.fleet.gate.Unlock() }
	plan, err := s.fleetPlan(r.Context())
	if err != nil {
		unlock()
		http.Error(w, "Нет списка нод", 503)
		return
	}
	if plan.Revision != req.Revision || !slices.ContainsFunc(plan.Nodes, func(n fleetNode) bool { return n.Enabled }) {
		unlock()
		http.Error(w, "Проверьте список включённых нод", 409)
		return
	}
	if s.fleet.run == nil && s.xray == nil {
		unlock()
		http.Error(w, "Обновление недоступно", 503)
		return
	}
	job := fleetJob{ID: req.ID, Version: req.Version, Status: "pending", Steps: []fleetStep{{Master: true, Name: "Master", State: "waiting"}}}
	for _, n := range plan.Nodes {
		state := "waiting"
		if !n.Enabled {
			state = "disabled"
		}
		job.Steps = append(job.Steps, fleetStep{ID: n.ID, Name: n.Name, State: state})
	}
	s.fleet.mu.Lock()
	if s.fleet.last.ID == job.ID {
		s.fleet.mu.Unlock()
		unlock()
		http.Error(w, "Повтор задания", 409)
		return
	}
	s.fleet.last = job
	s.fleet.mu.Unlock()
	worker := job
	worker.Steps = slices.Clone(job.Steps)
	go s.runXrayFleet(worker, plan, unlock)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, job)
}

// Only publish immutable snapshots: polling must not observe a partially updated result.
func (f *fleetTracker) publish(job fleetJob) {
	job.Steps = slices.Clone(job.Steps)
	f.mu.Lock()
	f.last = job
	f.mu.Unlock()
}

func (s *Server) runXrayFleet(job fleetJob, plan *fleetPlan, unlock func()) {
	active := 0
	defer func() {
		if recover() != nil {
			job.Steps[active].State = "unconfirmed"
			job.Status = "error"
		}
		job.Done = true
		s.fleet.mu.Lock()
		s.fleet.epoch = randHex(16) // invalidate pre-start and mid-run confirmations
		s.fleet.last = job
		unlock()
		s.fleet.mu.Unlock()
	}()
	for i, step := range job.Steps {
		if step.State == "disabled" {
			continue
		}
		active = i
		job.Steps[i].State = "running"
		s.fleet.publish(job)
		var target fleetNode
		if !step.Master {
			target = plan.Nodes[i-1]
		}
		state := s.runFleetStep(target, job.Version)
		job.Steps[i].State = state
		level := "ok"
		if state != "updated" && state != "current" {
			level = "error"
		}
		s.store.AddEvent("xray_fleet", level, fmt.Sprintf("Xray %s · %s · %s", job.Version, step.Name, state), "{}")
		if level == "error" {
			job.Status = "error"
			return
		}
	}
	job.Status = "applied"
}

func (s *Server) runFleetStep(n fleetNode, version string) string {
	if n.ID != "" {
		unlock, err := s.nodesAPI().LockNodeChange(n.ID)
		if err != nil {
			return "failed"
		}
		defer unlock()
		if state, _, _, _ := applyJobStatus(n.ID); state == "pending" {
			return "failed"
		}
		var ok bool
		err = s.store.DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM nodes WHERE id=? AND enabled=1 AND name=? AND host=? AND ssh_port=?)`, n.ID, n.Name, n.host, n.port).Scan(&ok)
		if err != nil {
			return "failed"
		}
		if !ok {
			return "changed"
		}
	}
	if s.fleet.run != nil {
		return s.fleet.run(n, version)
	}
	opts := xrayupdate.Options{Fleet: true}
	if n.ID == "" {
		// systemd may outlive this process: keep restore excluded until commit or rollback.
		opts.FleetGuardPath = restoreDBPath() + ".restore.lock"
	}
	script, err := xrayupdate.ScriptWithOptions(version, opts)
	if err != nil {
		return "failed"
	}
	if n.ID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		out, err := s.nodesAPI().SSHEnabledTarget(ctx, n.ID, n.host, n.port, script)
		return fleetReceipt(version, out, err)
	}
	out, stderr, err := xrayUpdateRun(script)
	state := fleetReceipt(version, out+"\n"+stderr, err)
	if state != "current" {
		s.reconcileXray()
	}
	if state == "updated" || state == "current" || state == "rolled_back" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if !s.fleetMasterReady(ctx) {
			return "unconfirmed"
		}
	}
	return state
}

// A lost transport can leave the independent systemd transaction running.
// Neither a timeout nor a version printed before disconnect proves rollback.
func fleetReceipt(version, out string, err error) string {
	text := strings.TrimSpace(out)
	if err != nil {
		if strings.HasSuffix("\n"+text, "\nXKIT_FLEET_ROLLED_BACK") {
			return "rolled_back"
		}
		return "unconfirmed"
	}
	for _, state := range []string{"updated", "current"} {
		if text == state+" "+version {
			return state
		}
	}
	return "unconfirmed"
}

func (s *Server) fleetMasterReady(ctx context.Context) bool {
	if s.xray == nil || s.store == nil {
		return false
	}
	if _, err := s.xray.OnlineUsers(ctx); err != nil {
		return false
	}
	return s.fleetAccessReady(ctx) && s.fleetRoutesReady(ctx) && ctx.Err() == nil
}
