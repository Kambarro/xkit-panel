package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/pathpolicy"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// The saved preference is local to this master. Never write an endpoint into
// nodes.host: it is the control-plane identity, not a transport preference.
type pathPreference = store.NodePathPreference
type pathSlot struct {
	agentMu    sync.Mutex // AWG start and agent replacement must not overlap
	dns        dnsPathCache
	history    *pathHistory
	mu         sync.Mutex
	policy     pathpolicy.State
	paths      nodesapi.NodePaths
	checked    time.Time
	active     string
	lastErr    string
	lastAlert  time.Time
	endpoint   string
	installed  map[string]any
	nextTarget int // alternate providers independently per node
}
type pathOperations struct {
	resolve  func(context.Context, string, string) map[string]time.Time
	discover func(context.Context, string, string) nodesapi.NodePaths
	test     func(context.Context, store.Node, string) (map[string]any, time.Duration, error)
	install  func(context.Context, string, map[string]any) error
}

func (s *Server) pathSlot(id string) *pathSlot {
	v, _ := s.nodePaths.LoadOrStore(id, &pathSlot{})
	return v.(*pathSlot)
}
func pathPingOverhead(host string) int {
	if ip, e := netip.ParseAddr(host); e == nil && ip.Unmap().Is6() {
		return 48
	}
	return 28
}
func pathKey(id string) string { return "node_path_v1:" + id }
func (s *Server) preference(id string) (pathPreference, error) {
	var value string
	e := s.store.DB().QueryRow(`SELECT value FROM settings WHERE key=?`, pathKey(id)).Scan(&value)
	if e == sql.ErrNoRows {
		return pathPreference{Mode: "legacy", Active: "legacy"}, nil
	}
	var p pathPreference
	if e != nil || json.Unmarshal([]byte(value), &p) != nil || !validPathMode(p.Mode) {
		return p, errors.New("Не удалось прочитать настройку маршрута")
	}
	return p, nil
}
func validPathMode(mode string) bool {
	return mode == "legacy" || mode == "ipv4" || mode == "ipv6" || mode == "auto" || mode == "optimal"
}
func (s *Server) pathNode(id string) *store.Node {
	n := s.getNode(id)
	if n == nil {
		return nil
	}
	var awg int
	if e := s.store.DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM awg_cascades WHERE node_id=? AND enabled=1)`, id).Scan(&awg); e != nil {
		return nil
	}
	if awg != 0 {
		n.Tunnel = "awg"
	}
	return n
}

// Copy the actual outbound, including SNI and keys. No config regeneration,
// DNS override or edits to the master file. Refuse ambiguous destinations.
func pathOutbound(raw []byte, id, ip string, mtu int) (map[string]any, error) {
	invalid := errors.New("Не найден однозначный исходящий туннель ноды")
	addr, e := netip.ParseAddr(ip)
	if e != nil || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return nil, invalid
	}
	ob, err := tunnel.ReadMasterOutbound(raw, id)
	stream, _ := ob["streamSettings"].(map[string]any)
	dst, _ := ob["settings"].(map[string]any)
	if err != nil || stream == nil || dst == nil {
		return nil, invalid
	}
	switch ob["protocol"] {
	case "vless":
		sock, _ := stream["sockopt"].(map[string]any)
		params := tunnel.Params{Host: ip, ExplicitFamily: true, MTU: mtu}
		if mss := params.TCPMSS(); mss > 0 {
			if sock == nil {
				sock = map[string]any{}
				stream["sockopt"] = sock
			}
			sock["tcpMaxSeg"] = mss
		}
	case "hysteria":
	default:
		return nil, invalid
	}
	dst["address"] = ip
	return ob, nil
}

func (s *Server) snapshotPathOutbound(id, ip string) (map[string]any, error) {
	raw, err := s.nodesAPI().MasterSnapshot()
	if err != nil {
		return nil, err
	}
	return pathOutbound(raw, id, ip, s.store.NodeMTU(id))
}

func (s *Server) pathOperations() *pathOperations {
	if s.pathOps != nil {
		return s.pathOps
	}
	a := s.nodesAPI()
	return &pathOperations{resolve: resolveDNSPath, discover: a.CurrentPaths, install: s.ctrl.SetPathOutbound, test: func(ctx context.Context, n store.Node, ip string) (map[string]any, time.Duration, error) {
		ob, e := s.snapshotPathOutbound(n.ID, ip)
		if e != nil {
			return nil, 0, e
		}
		d, e := nodesapi.CheckPathOutbound(ctx, ob)
		return ob, d, e
	}}
}

func (s *Server) nodePath(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID   string `json:"id"`
		Mode string `json:"mode"`
	}
	if r.Method == http.MethodPost {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || !validPathMode(body.Mode) {
			http.Error(w, "Неверный режим подключения", 400)
			return
		}
	} else {
		body.ID = r.URL.Query().Get("id")
	}
	n := s.pathNode(body.ID)
	if n == nil || body.ID == "" {
		http.Error(w, "Нода не найдена", 404)
		return
	}
	slot := s.pathSlot(n.ID)
	if r.Method == http.MethodPost {
		if s.ctrl == nil && s.pathOps == nil {
			http.Error(w, "Управление маршрутами недоступно", 503)
			return
		}
		if body.Mode != "legacy" && (!n.Enabled || n.Tunnel == "" || nodesapi.SurveyRunning(n.ID)) {
			http.Error(w, "Проверьте состояние ноды и дождитесь завершения диагностики", 409)
			return
		}
		s.pathGuard.Lock()
		defer s.pathGuard.Unlock()
		fresh := s.pathNode(n.ID)
		if pending, err := s.store.PendingExitDNS(n.ID); err != nil || pending {
			http.Error(w, nodesapi.ErrDNSUnconfirmed.Error(), http.StatusConflict)
			return
		}
		if nodesapi.SiteMigrationPending(s.store, n.ID) {
			http.Error(w, "Сначала подтвердите результат миграции сайта ноды", http.StatusConflict)
			return
		}
		if fresh == nil || fresh.Host != n.Host || fresh.Port != n.Port || fresh.Tunnel != n.Tunnel {
			http.Error(w, "Нода изменилась, обновите страницу", 409)
			return
		}
		started := s.startNodePath(*fresh, body.Mode)
		if !started {
			http.Error(w, "Изменение уже выполняется", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		writeJSON(w, map[string]any{"running": true, "id": n.ID})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	p, e := s.preference(n.ID)
	if e != nil {
		http.Error(w, e.Error(), 500)
		return
	}
	status, jobErr, _, _ := applyJobStatus(n.ID)
	result := map[string]any{"mode": p.Mode, "active": "legacy", "transport": n.Tunnel, "running": status == "pending", "error": ""}
	if status == "pending" {
		writeJSON(w, result)
		return
	}
	// A timed-out job may never have owned the slot. Report its result
	// even while the previous discovery or probe still holds the lock.
	timedOut := status == "error" && jobErr == errPathTimeout.Error()
	if timedOut {
		result["error"] = jobErr
		if !slot.mu.TryLock() {
			writeJSON(w, result)
			return
		}
	} else {
		slot.mu.Lock()
	}
	defer slot.mu.Unlock()
	if refreshed, err := s.preference(n.ID); err == nil {
		result["mode"] = refreshed.Mode
	}
	if time.Since(slot.checked) > time.Minute {
		slot.paths = s.pathOperations().discover(r.Context(), n.ID, n.Host)
		slot.checked = time.Now()
	}
	if slot.active != "" {
		result["active"] = slot.active
	}
	result["ipv4"] = slot.paths.IPv4
	result["ipv6"] = slot.paths.IPv6
	result["quality"] = s.pathQuality(*n, slot, time.Now())
	if !timedOut {
		result["error"] = slot.lastErr
	}
	writeJSON(w, result)
}

var errPathTimeout = errors.New("Истекло время ожидания изменения маршрута")

func (slot *pathSlot) lockContext(ctx context.Context) bool {
	if !slot.mu.TryLock() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return false
			case <-tick.C:
			}
			if slot.mu.TryLock() {
				break
			}
		}
	}
	// A tick and cancellation can race, and the timer callback may lag.
	deadline, bounded := ctx.Deadline()
	if ctx.Err() != nil || (bounded && !time.Now().Before(deadline)) {
		slot.mu.Unlock()
		return false
	}
	return true
}

func (s *Server) startNodePath(n store.Node, mode string) bool {
	slot := s.pathSlot(n.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	_, started := s.startApplyJob(n.ID, "node_path", func() error {
		defer cancel()
		if !slot.lockContext(ctx) {
			return errPathTimeout
		}
		defer slot.mu.Unlock()
		_, err := s.selectPath(ctx, slot, n, mode, true)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				err = errPathTimeout
			}
			slot.lastErr = err.Error()
			s.pathEvent(n.ID, "error", slot.lastErr)
		}
		return err
	})
	if !started {
		cancel()
	}
	return started
}

func (s *Server) installedPath(id, mode string) {
	if !validPathMode(mode) || mode == "legacy" {
		return
	}
	s.pathGuard.Lock()
	defer s.pathGuard.Unlock()
	n := s.pathNode(id)
	pending, err := s.store.PendingExitDNS(id)
	if err != nil || pending || n == nil || !n.Enabled || n.Tunnel == "" || (s.ctrl == nil && s.pathOps == nil) || !s.startNodePath(*n, mode) {
		s.pathEvent(id, "warn", "После установки не удалось запустить проверку маршрута")
	}
}

func (s *Server) pathEvent(id, status, text string) {
	s.store.AddEvent("node_path", status, "Нода "+id+": "+text, fmt.Sprintf(`{"node":%q}`, id))
}

// Serialize configuration edits against the start of a path transaction.
// The existing apply-job lock covers async changes after the handler returns.
func (s *Server) guardNodePath(next http.HandlerFunc) http.HandlerFunc {
	return s.guardPathChange(next, false)
}

func (s *Server) guardPathChange(next http.HandlerFunc, reconcileSite bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.pathGuard.Lock()
		defer s.pathGuard.Unlock()
		var body struct {
			ID  string   `json:"id"`
			IDs []string `json:"ids"`
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if e != nil {
			http.Error(w, "Слишком большой запрос", 413)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if len(raw) > 0 && json.Unmarshal(raw, &body) != nil {
			http.Error(w, "Неверный запрос", 400)
			return
		}
		if body.ID != "" {
			body.IDs = append(body.IDs, body.ID)
		}
		// DeleteNode gives the query parameter precedence over the JSON body.
		if id := r.URL.Query().Get("id"); id != "" && (len(body.IDs) != 0 || r.URL.Path == "/api/nodes/delete") {
			body.IDs = append(body.IDs, id)
		}
		if len(body.IDs) == 0 {
			nodes, e := s.store.AllNodesFull()
			if e != nil {
				http.Error(w, "Не удалось проверить маршруты", 503)
				return
			}
			for _, n := range nodes {
				body.IDs = append(body.IDs, n.ID)
			}
		}
		for _, id := range body.IDs {
			if message := s.pathMaintenanceBlock(id, reconcileSite, r.URL.Path == "/api/nodes/repair-ufw"); message != "" {
				http.Error(w, message, 409)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) pathChangeBlock(id string, reconcileSite bool) string {
	return s.pathMaintenanceBlock(id, reconcileSite, false)
}

func (s *Server) pathMaintenanceBlock(id string, reconcileSite, repairAccess bool) string {
	if !repairAccess {
		if pending, err := s.store.PendingExitDNS(id); err != nil || pending {
			return nodesapi.ErrDNSUnconfirmed.Error()
		}
	}
	if !reconcileSite && nodesapi.SiteMigrationPending(s.store, id) {
		return "Сначала подтвердите результат миграции сайта ноды"
	}
	p, e := s.preference(id)
	status, _, _, _ := applyJobStatus(id)
	if e != nil || p.Mode != "legacy" || status == "pending" {
		return "Сначала завершите операцию и верните исходный маршрут ноды"
	}
	return ""
}
