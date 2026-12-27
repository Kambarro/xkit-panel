package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	snapshotMaxReads = 12
	snapshotMaxQuery = 2048
	snapshotMaxBody  = 1 << 20
	snapshotTimeout  = 5 * time.Second
)

type snapshotResult struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

func (s *Server) panelSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// APIKeyAuth bypasses Require for valid keys, even alongside a valid cookie.
	// Reject the principal independently of the URL, prefix and header spelling.
	if s.auth == nil || r.Context().Value(apiKeyCtxKey{}) != nil || len(r.Header.Values("Authorization")) != 0 {
		http.Error(w, "cookie session required", http.StatusForbidden)
		return
	}
	s.auth.Require("/login", http.HandlerFunc(s.serveSnapshot)).ServeHTTP(w, r)
}

func (s *Server) serveSnapshot(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) > snapshotMaxQuery {
		http.Error(w, "query too long", http.StatusRequestURITooLong)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	reads := q["read"]
	if err != nil || len(q) != 1 || len(reads) == 0 || len(reads) > snapshotMaxReads {
		http.Error(w, "invalid snapshot", 400)
		return
	}
	jobs := make([]snapshotJob, len(reads))
	for i, read := range reads {
		h := s.snapshotHandler(read)
		if h == nil {
			http.Error(w, "unsupported read", 400)
			return
		}
		// Internal reads deliberately carry no cookies. Authorize the outer
		// session once; an unauthorized item must not block other settings.
		if read == "backup" && s.ownerSessionStatus(r) == http.StatusOK {
			h = s.backupAPI().BackupStatus
		}
		jobs[i] = snapshotJob{read, h}
	}
	ctx, cancel := context.WithTimeout(r.Context(), snapshotTimeout)
	defer cancel()
	writeJSON(w, map[string]any{"results": runSnapshot(ctx, jobs)})
}

func (s *Server) snapshotHandler(read string) http.HandlerFunc {
	switch read {
	case "dashboard":
		return s.dashboard
	case "setup-status":
		return s.setupStatus
	case "nodes":
		return s.nodes
	case "nodes/quality/all?period=24h":
		return s.nodesQualityAll
	case "clients":
		return s.clients
	case "balancer":
		return s.balancerView
	case "squads":
		return s.listSquads
	case "inbounds":
		return s.listInbounds
	case "amnezia":
		return s.awgStatus
	case "tgproxy":
		return s.snapshotTGProxy
	case "firewall":
		return s.firewallStatus
	case "routing/exclude-apps":
		return s.excludeApps
	case "routing/mode":
		return s.routingMode
	case "system/bbr":
		return s.systemBBR
	case "bot":
		return s.botStatus
	case "metrics?network=recent":
		return s.metricsHistory
	case "settings?key=expert_mode", "settings?key=rollback_timeout_sec", "settings?key=auto_rollback_enabled":
		return s.getSettings
	case "backup":
		return s.backupStatus
	case "clients/activity":
		return s.clientsActivity
	case "sysstats":
		return s.sysstatsHandler
	case "mtu":
		return s.getMTU
	}
	// Match the exact UI spelling, never normalize paths or parse inner queries twice.
	prefix, period, ok := strings.Cut(read, "period=")
	if ok && (prefix == "metrics?" || prefix == "metrics?network=1&") {
		switch period {
		case "5m", "15m", "1h", "6h", "12h", "24h", "7d", "30d":
			return s.metricsHistory
		}
	}
	return nil
}

// tgproxyLatestVersion asks githubReleasesFull for 1+4 releases (5 min TTL).
// Leave a full minute for the local version probe; cold refresh belongs to
// the standalone GET, never deliberately launch curl on a snapshot miss.
func (s *Server) snapshotTGProxy(w http.ResponseWriter, r *http.Request) {
	if s.tgMgr != nil && s.tgTunnel != nil {
		ghCache.Lock()
		entry, ok := ghCache.m["telemt/telemt:5"]
		ghCache.Unlock()
		if !ok || time.Since(entry.ts) >= 4*time.Minute {
			http.Error(w, "standalone read required", http.StatusServiceUnavailable)
			return
		}
	}
	s.tgproxyStatus(w, r)
}

type snapshotJob struct {
	read    string
	handler http.HandlerFunc
}

// Bound even handlers that ignore cancellation. Their slots stay occupied until
// they actually exit; late writes never touch the HTTP response or result slice.
var snapshotSlots = make(chan struct{}, 16)

func runSnapshot(ctx context.Context, jobs []snapshotJob) []snapshotResult {
	type reply struct {
		index  int
		result snapshotResult
	}
	results := make([]snapshotResult, len(jobs))
	queue := make(chan int, len(jobs))
	done := make(chan reply, len(jobs))
	positions := make(map[string][]int, len(jobs))
	for i, job := range jobs {
		results[i].Status = http.StatusGatewayTimeout
		if len(positions[job.read]) == 0 {
			queue <- i
		}
		positions[job.read] = append(positions[job.read], i)
	}
	close(queue)
	for range min(len(positions), 4) {
		go func() {
			for i := range queue {
				select {
				case <-ctx.Done():
					return
				case snapshotSlots <- struct{}{}:
				}
				res := jobs[i].run(ctx)
				<-snapshotSlots
				done <- reply{i, res}
			}
		}()
	}
	for range len(positions) {
		select {
		case <-ctx.Done():
			return results
		case item := <-done:
			for _, i := range positions[jobs[item.index].read] {
				results[i] = item.result
			}
		}
	}
	return results
}

func (job snapshotJob) run(ctx context.Context) (result snapshotResult) {
	defer func() {
		if recover() != nil {
			result = snapshotResult{Status: http.StatusInternalServerError}
		}
	}()
	if ctx.Err() != nil {
		return snapshotResult{Status: http.StatusGatewayTimeout}
	}
	path, query, _ := strings.Cut(job.read, "?")
	r := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/api/" + path, RawQuery: query}, RequestURI: "/api/" + job.read, Header: make(http.Header), Body: http.NoBody}
	w := &snapshotWriter{header: make(http.Header)}
	job.handler(w, r.WithContext(ctx))
	if w.overflow {
		// A large history can still be fetched through its normal GET.
		return snapshotResult{Status: http.StatusRequestEntityTooLarge}
	}
	if !strings.HasPrefix(w.header.Get("Content-Type"), "text/plain") && json.Valid(w.body) {
		result.Body = w.body
	} else if w.status < 400 {
		return snapshotResult{Status: http.StatusBadGateway}
	}
	result.Status = w.status
	return result
}

type snapshotWriter struct {
	header   http.Header
	status   int
	body     []byte
	overflow bool
}

func (w *snapshotWriter) Header() http.Header { return w.header }
func (w *snapshotWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}
func (w *snapshotWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.overflow || len(p) > snapshotMaxBody-len(w.body) {
		w.overflow = true
		return 0, io.ErrShortWrite
	}
	w.body = append(w.body, p...)
	return len(p), nil
}
