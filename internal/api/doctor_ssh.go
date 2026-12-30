package api

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/masterssh"
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

var (
	doctorSSHPortFile = systemapi.SSHPortFromFile
	doctorSSHInspect  = masterssh.Inspect
	doctorSSHApply    = masterssh.Migrate
	doctorSSHF2B      = securityapi.MasterFail2ban
)

// PanelSession сверяет и отозванную вне процесса сессию, в отличие от кеша User.
func (s *Server) doctorSSHSession(r *http.Request) string {
	if s.ownerSessionStatus(r) != http.StatusOK {
		return ""
	}
	user, change := s.auth.PanelSession(r)
	if user == "" || change || user != s.auth.AdminUsername() {
		return ""
	}
	cookie, err := r.Cookie("xkit_session")
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (s *Server) doctorSSHPort(ctx context.Context) int {
	raw := doctorSSHPortFile()
	p, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || p == 0 || p == 22 || strconv.FormatUint(p, 10) != raw {
		return 0
	}
	var saved string
	if s.store.DB().QueryRowContext(ctx, `SELECT value FROM settings WHERE key='ssh_port'`).Scan(&saved) != nil || saved != raw {
		return 0
	}
	return int(p)
}

func (s *Server) doctorSSHView(ctx context.Context) masterssh.View {
	port := s.doctorSSHPort(ctx)
	unknown := masterssh.View{State: "unknown", Port: port}
	if port == 0 {
		return unknown
	}
	v, err := doctorSSHInspect(ctx, port)
	if err != nil || ctx.Err() != nil || v.Port != port {
		return unknown
	}
	switch v.State {
	case "legacy", "ready", "manual", "pending":
		return v
	}
	return unknown
}

// One current preview per session: refreshing Doctor on another device
// must not invalidate an open confirmation or extend its deadline.
type sshControl struct {
	mu     sync.Mutex
	offers map[[32]byte]sshOffer
}

type sshOffer struct {
	key   string
	view  masterssh.View
	until time.Time
}

func sshEligible(v masterssh.View, f securityapi.Fail2banState) bool {
	if v.State != "legacy" || v.Stamp == "" || v.Port != f.SSHPort || !f.PortMatch || !f.Running || !f.Enabled {
		return false
	}
	if !f.Protected && (f.RepairBlock != "f2b_pending" || f.CurrentlyBanned != 0 || len(f.Banned) != 0) {
		return false
	}
	addr, err := netip.ParseAddr(v.Peer)
	if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || slices.Contains(f.Banned, addr.String()) {
		return false
	}
	// MasterFail2ban verifies a single native nft action. A second action
	// listing 22 does not prove that the verified one covers both ports.
	if len(f.Actions) != 1 {
		return false
	}
	a := f.Actions[0]
	if !a.TCP || (a.Name != "nftables" && a.Name != "nftables-multiport") {
		return false
	}
	var primary, fallback bool
	for p := range strings.SplitSeq(a.Port, ",") {
		switch strings.TrimSpace(p) {
		case strconv.Itoa(v.Port):
			primary = true
		case "22", "ssh":
			fallback = true
		}
	}
	return primary && fallback
}

func (s *Server) doctorSSHChecks() (securityapi.Fail2banState, []DoctorCheck) {
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	f := doctorSSHF2B(ctx, s.store)
	v := s.doctorSSHView(ctx)
	if v.Port == 0 {
		return f, nil
	}
	p := DoctorCheck{ID: "ssh_primary", Name: fmt.Sprintf("SSH · основной порт %d/TCP", v.Port)}
	b := DoctorCheck{ID: "ssh_fallback", Name: "SSH · резервный порт 22/TCP"}
	switch v.State {
	case "legacy":
		p.Status, p.Detail = "warn", "UFW разрешает вход только с одного адреса"
		b.Status, b.Detail = "warn", "UFW разрешает вход с любого адреса"
		b.Fixable = sshEligible(v, f)
	case "ready":
		p.Status, p.Detail = "ok", "UFW разрешает вход с любого адреса"
		b.Status, b.Detail = "ok", "UFW разрешает вход только с одного адреса"
	case "pending":
		p.Status, p.Detail = "info", "Ожидается подтверждение входа по SSH"
		b.Status, b.Detail = "info", "Изменение доступа ещё не завершено"
	case "manual":
		p.Status, p.Detail = "info", "Доступ настроен вручную"
		b.Status, b.Detail = "info", "Резервным доступом панель не управляет"
	default:
		p.Status, p.Detail = "unknown", "Не удалось проверить основной вход"
		b.Status, b.Detail = "unknown", "Не удалось проверить резервный вход"
	}
	return f, []DoctorCheck{p, b}
}

// The cached snapshot is shared by the dashboard, manual checks and the bot.
func (s *Server) doctorForRequest(r *http.Request, snap *doctorSnapshot) *doctorSnapshot {
	if snap == nil {
		return nil
	}
	for i, c := range snap.Checks {
		if c.ID == "ssh_fallback" && c.Fixable && s.doctorSSHSession(r) == "" {
			copy := *snap
			copy.Checks = slices.Clone(snap.Checks)
			copy.Checks[i].Fixable = false
			return &copy
		}
	}
	return snap
}

func (s *Server) doctorSSHPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOwnerSession(w, r) || !samePanelOrigin(w, r) {
		return
	}
	session := s.doctorSSHSession(r)
	if session == "" {
		http.Error(w, "Требуется действующая сессия владельца", 403)
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 15*time.Second)
	defer stop()
	v := s.doctorSSHView(ctx)
	var key string
	if v.State == "legacy" && sshEligible(v, doctorSSHF2B(ctx, s.store)) && ctx.Err() == nil {
		key = newUUID()
	}
	id := sha256.Sum256([]byte(session))
	o := &s.doctorSSH
	o.mu.Lock()
	// The session may have been revoked while inspecting UFW and Fail2ban.
	if s.doctorSSHSession(r) != session {
		delete(o.offers, id)
		o.mu.Unlock()
		http.Error(w, "Требуется действующая сессия владельца", 403)
		return
	}
	for k, offer := range o.offers {
		if k == id || !time.Now().Before(offer.until) {
			delete(o.offers, k)
		}
	}
	if key != "" {
		if o.offers == nil {
			o.offers = make(map[[32]byte]sshOffer)
		}
		o.offers[id] = sshOffer{key, v, time.Now().Add(5 * time.Minute)}
	}
	o.mu.Unlock()
	writeJSON(w, map[string]any{"state": v.State, "port": v.Port, "peer": v.Peer, "key": key})
}

func (s *Server) doctorSSHMigrate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOwnerJSON(w, r) {
		return
	}
	session := s.doctorSSHSession(r)
	if session == "" || r.Header.Get("Origin") == "" {
		http.Error(w, "Требуется действующая сессия владельца", 403)
		return
	}
	var body struct {
		Confirm bool   `json:"confirm"`
		Key     string `json:"key"`
		Port    int    `json:"port"`
		Peer    string `json:"peer"`
	}
	if json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 4096), &body, json.RejectUnknownMembers(true)) != nil || !body.Confirm || body.Key == "" || body.Port <= 0 || body.Peer == "" {
		http.Error(w, "Подтвердите параметры доступа SSH", 400)
		return
	}
	const stale = "Состояние SSH изменилось. Повторите проверку"
	o := &s.doctorSSH
	if !o.mu.TryLock() {
		http.Error(w, "Проверка SSH уже идёт", 409)
		return
	}
	defer o.mu.Unlock()
	id := sha256.Sum256([]byte(session))
	offer := o.offers[id]
	view, until := offer.view, offer.until
	if body.Key != offer.key || body.Port != view.Port || body.Peer != view.Peer || !time.Now().Before(until) {
		http.Error(w, stale, 409)
		return
	}
	release, err := panelUpdateAcquireLock()
	if err != nil {
		http.Error(w, "Обслуживание панели уже идёт", 409)
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 12*time.Second)
	defer stop()
	if s.doctorSSHView(ctx) != view || !sshEligible(view, doctorSSHF2B(ctx, s.store)) || ctx.Err() != nil || s.doctorSSHSession(r) != session || !time.Now().Before(until) {
		release()
		delete(o.offers, id)
		http.Error(w, stale, 409)
		return
	}
	job, msg := s.startLockedMaintenance("@ssh", "ssh", "Доктор: доступ SSH", release, func() error {
		// Migrate waits for a separate SSH login and may still need time for rollback.
		ctx, stop := context.WithTimeout(context.Background(), 6*time.Minute)
		defer stop()
		if s.doctorSSHPort(ctx) != view.Port || !time.Now().Before(until) {
			return errors.New(stale)
		}
		if doctorSSHApply(ctx, view) != nil {
			return errors.New("Изменение SSH не подтверждено. Не закрывайте текущую сессию, проверьте SSH и UFW")
		}
		fresh := s.doctorSSHView(ctx)
		if fresh.State != "ready" || fresh.Port != view.Port || fresh.Peer != view.Peer {
			return errors.New("Не удалось подтвердить итоговые правила SSH. Не закрывайте текущую сессию")
		}
		return nil
	})
	if msg != "" {
		http.Error(w, msg, 409)
		return
	}
	clear(o.offers)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]string{"id": "@ssh", "kind": "ssh", "status": "pending", "job_id": job})
}
