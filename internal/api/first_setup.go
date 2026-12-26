package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

// The first subscription is a client, never a second panel login. Only an
// explicit clean setup may own it. A matching name alone is not ownership.
const firstEmail = "admin@xkit.local"

type setupProgress struct {
	Step         int
	Selected     []string
	Revision     int
	AWGStarted   bool              // only the listener started by this clean wizard can be reverted
	Owner        string            // fingerprint only; never put subscription credentials in settings
	Profiles     map[string]string `json:",omitempty"`
	RealityInSub *bool             `json:",omitempty"` // nil means the preview did not verify visibility
}

func (s *Server) setupEstablished() (bool, error) {
	var used bool
	err := s.store.DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM clients) OR EXISTS(SELECT 1 FROM nodes)
    OR EXISTS(SELECT 1 FROM inbounds WHERE tag NOT IN ('api-in','api','vless-reality','tls-dispatcher'))
    OR EXISTS(SELECT 1 FROM awg_server WHERE enabled=1)`).Scan(&used)
	return used, err
}

func (s *Server) setupProgress() (state setupProgress, err error) {
	var raw string
	err = s.store.DB().QueryRow(`SELECT value FROM settings WHERE key='wizard_progress'
		AND NOT EXISTS (SELECT 1 FROM settings WHERE key='wizard_done' AND value IN ('1','skipped'))`).Scan(&raw)
	// Restore clears an imported draft without deleting its settings row.
	if errors.Is(err, sql.ErrNoRows) || (err == nil && raw == "") {
		return state, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &state)
	}
	return
}

func (s *Server) saveProgress(state setupProgress) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return s.store.SetSetting("wizard_progress", string(data))
}

func firstTag(id string) string {
	if id == "reality" {
		return realityAnchorTag
	}
	return "preset-" + id
}

func validSetupChoice(ids []string) bool {
	for i, id := range ids {
		switch id {
		case "reality", "xhttp", "hysteria2", "amnezia":
		default:
			return false
		}
		if slices.Contains(ids[:i], id) {
			return false
		}
	}
	return len(ids) > 0
}

func clientStamp(cl *store.Client) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(cl.UUID+":"+cl.SubID)))
}

// Persist the claim before INSERT. A retry either finds exactly the original
// credentials or refuses to adopt the account. Never upsert an existing user.
func (s *Server) provisionFirst(ctx context.Context, state *setupProgress) error {
	cl, err := s.store.GetClient(firstEmail)
	if err != nil {
		return err
	}
	if cl == nil {
		cl = &store.Client{Email: firstEmail, Name: "Admin", Country: "any", UUID: newUUID(), SubID: randHex(8), Enabled: true}
		state.Owner = clientStamp(cl)
		if err := s.saveProgress(*state); err != nil {
			return err
		}
		created, err := s.store.InsertClientIfAbsent(*cl)
		if err != nil || !created {
			return errors.New("owner conflict")
		}
		s.store.AddEvent("client_created", "ok", "Создана личная подписка администратора", "{}")
	}
	if !cl.Enabled || clientStamp(cl) != state.Owner {
		return errors.New("owner changed")
	}
	if !s.ownsCleanSetup(*state) {
		return errors.New("setup changed")
	}
	if state.AWGStarted && !s.firstAWGPeer(ctx, state, cl) {
		return errors.New("AWG peer unavailable")
	}
	if slices.Contains(state.Selected, "hysteria2") {
		ib, err := s.store.GetInbound(firstTag("hysteria2"))
		if err != nil || ib == nil || state.Profiles["hysteria2"] != firstStamp(ib) {
			return errors.New("hysteria2 changed")
		}
		s.firstHy2Access(ib, cl)
		// Provision can persist the new clients before prepare saves step 2.
		if next := firstStamp(ib); next != state.Profiles["hysteria2"] {
			state.Profiles[firstHy2Next] = next
			if err := s.saveProgress(*state); err != nil {
				return err
			}
			state.Profiles["hysteria2"] = next
			delete(state.Profiles, firstHy2Next)
		}
	}
	return s.ProvisionClientAccess(ctx, cl.Email)
}

// A saved draft is not permission to change a server that has since been
// configured from another tab, the bot or an archive.
func (s *Server) ownsCleanSetup(state setupProgress) bool {
	var foreign bool
	err := s.store.DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM clients WHERE email<>?) OR EXISTS(SELECT 1 FROM nodes)
    OR EXISTS(SELECT 1 FROM inbounds WHERE tag NOT IN ('api-in','api','vless-reality','tls-dispatcher','preset-xhttp','preset-hysteria2'))
    OR EXISTS(SELECT 1 FROM awg_peers WHERE email<>?)`, firstEmail, firstEmail).Scan(&foreign)
	if err != nil || foreign || !s.ownsFirstProfiles(state) {
		return false
	}
	s.awgMu.Lock()
	awg := s.firstAWGLocked(state)
	s.awgMu.Unlock()
	if awg == nil {
		return false
	}
	cl, err := s.store.GetClient(firstEmail)
	return err == nil && (cl == nil && state.Owner == "" || cl != nil && cl.Enabled && clientStamp(cl) == state.Owner)
}

// An interrupted browser must not cancel an in-flight apply. Keep the durable
// draft until all presets succeed; after a crash only an explicit retry writes.
func (s *Server) advanceSetup(w http.ResponseWriter, r *http.Request, action string, ids []string, rev int) {
	if !s.wizardMu.TryLock() {
		http.Error(w, "Настройка уже выполняется", 409)
		return
	}
	defer s.wizardMu.Unlock()
	state, err := s.setupProgress()
	used, usedErr := s.setupEstablished()
	if err != nil || usedErr != nil {
		http.Error(w, "Ошибка чтения данных", 500)
		return
	}
	if s.store.GetSetting("pass_changed", "") != "1" || s.store.GetSetting("wizard_done", "0") != "0" || (state.Step == 0 && used) || rev != state.Revision {
		http.Error(w, "Состояние изменилось. Обновите страницу", 409)
		return
	}
	if action == "finish" || action == "skip" {
		outcome := "skipped"
		if action == "finish" {
			if state.Step != 3 || !s.wizardCheck(r, state).OK {
				http.Error(w, "Проверка подключения не пройдена", 409)
				return
			}
			outcome = "1"
		}
		if err := s.store.SetSetting("wizard_done", outcome); err != nil {
			http.Error(w, "Не удалось завершить настройку", 500)
			return
		}
		s.store.AddEvent("wizard", "info", "Первоначальная настройка: "+action, "{}")
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	// Steps 1 and 2 are the same draft. No listeners or users until explicit apply.
	if (action == "prepare" || action == "apply") && (!s.resumeFirstHy2(&state) || !s.ownsCleanSetup(state)) {
		http.Error(w, "Панель уже используется", 409)
		return
	}
	if action == "draft" || action == "prepare" {
		if !validSetupChoice(ids) && !(action == "draft" && ids != nil && len(ids) == 0) {
			http.Error(w, "Проверьте выбор протоколов", 400)
			return
		}
		state.Step = 1
		state.RealityInSub = nil
		if action == "prepare" {
			state.Step = 2
			if anchor, err := s.store.GetInbound(realityAnchorTag); err == nil && anchor != nil && anchor.Enabled {
				state.RealityInSub = &anchor.InSub
			}
		}
		state.Selected = ids
		state.Revision++
		if err := s.saveProgress(state); err != nil {
			http.Error(w, "Ошибка сохранения", 500)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "revision": state.Revision})
		return
	}
	// A confirmation can only apply the exact preview stored by this owner.
	if action != "apply" || state.Step != 2 || len(ids) != 0 || !validSetupChoice(state.Selected) {
		http.Error(w, "Сначала проверьте выбор протоколов", 409)
		return
	}
	ids = state.Selected
	release, err := panelupdate.AcquireJob(restoreDBPath())
	if err != nil {
		http.Error(w, "Идёт восстановление или обновление", 409)
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 120*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	fail := func(reason string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(503)
		writeJSON(w, map[string]any{"ok": false, "failed": reason, "revision": state.Revision})
	}
	// Consume this confirmation before any external side effect. A crash or
	// partial failure returns to the saved choice, never an automatic retry.
	state.Step = 1
	state.Revision++
	if err := s.saveProgress(state); err != nil {
		http.Error(w, "Ошибка сохранения", 500)
		return
	}
	if reason := s.firstPreflight(ctx, state); reason != "" {
		fail(reason)
		return
	}
	// Reconnect can replace the shared Handler. Keep one private connection
	// for full configuration snapshots throughout this apply.
	check, err := xray.Dial(s.xray.Addr())
	if err != nil {
		fail("xray")
		return
	}
	defer check.Close()
	if !s.firstProfilesLive(ctx, state, check.Handler) {
		fail("xray")
		return
	}
	if state.Profiles == nil {
		state.Profiles = make(map[string]string)
	}
	for _, id := range ids {
		if id != "reality" && id != "amnezia" && !s.setFirstProfile(r, &state, check.Handler, id, true) {
			fail(id)
			return
		}
	}
	if !s.setFirstAWG(ctx, &state, slices.Contains(ids, "amnezia")) {
		fail("amnezia")
		return
	}
	for _, id := range firstOptional {
		if !slices.Contains(ids, id) && !s.setFirstProfile(r, &state, check.Handler, id, false) {
			fail(id)
			return
		}
	}
	updated, err := s.store.CompareAndSetInboundInSub(realityAnchorTag, *state.RealityInSub, slices.Contains(ids, "reality"))
	if err != nil {
		fail("reality")
		return
	}
	if !updated {
		fail("changed")
		return
	}
	if err := s.provisionFirst(ctx, &state); err != nil || !s.ownsCleanSetup(state) ||
		!s.firstProfilesLive(ctx, state, check.Handler) || !s.firstSetupCheck(r, state).OK {
		fail("client")
		return
	}
	if err := s.store.SetSetting("setup_protocols", strings.Join(ids, ",")); err != nil {
		fail("save")
		return
	}
	state.Step = 3
	state.Revision++
	if err := s.saveProgress(state); err != nil {
		fail("save")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "revision": state.Revision})
}

type firstChecks struct {
	Step     int             `json:"step"`
	Revision int             `json:"revision"`
	Failed   string          `json:"failed,omitempty"`
	OK       bool            `json:"all_ok"`
	IP       bool            `json:"ip_only"`
	Results  map[string]bool `json:"results"`
}

// Check the local control plane and the actual account in each requested
// listener. This does not claim that a mobile network permits the transport.
func (s *Server) firstSetupCheck(r *http.Request, state setupProgress) firstChecks {
	results := map[string]bool{}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	cl, err := s.store.GetClient(firstEmail)
	results["client"] = err == nil && cl != nil && cl.Enabled && state.Owner == clientStamp(cl)
	anchor, e := s.store.GetInbound(realityAnchorTag)
	results["xray"] = e == nil && anchor != nil && anchor.Enabled && anchor.InSub == slices.Contains(state.Selected, "reality") && s.xray != nil && s.xray.InboundExists(ctx, realityAnchorTag)
	for _, id := range state.Selected {
		if id == "amnezia" {
			results[id] = results["client"] && results["xray"] && s.firstAWGLive(ctx, state, cl)
		} else {
			tag := firstTag(id)
			ib, e := s.store.GetInbound(tag)
			results[id] = results["client"] && results["xray"] && e == nil && ib != nil && ib.Enabled && ib.InSub &&
				s.xray.HasInboundAccount(ctx, tag, firstEmail, cl.UUID, ib.Protocol)
		}
	}
	ok := validSetupChoice(state.Selected) && s.store.GetSetting("pass_changed", "") == "1"
	for _, passed := range results {
		ok = ok && passed
	}
	return firstChecks{Step: state.Step, Revision: state.Revision, OK: ok, IP: net.ParseIP(s.domain) != nil, Results: results}
}

// A preview never promises working access. Only step 3 can issue a subscription.
func (s *Server) wizardCheck(r *http.Request, state setupProgress) firstChecks {
	if state.Step == 2 {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		reason := s.firstPreflight(ctx, state)
		return firstChecks{Step: state.Step, Revision: state.Revision, IP: net.ParseIP(s.domain) != nil, OK: reason == "", Failed: reason}
	}
	check := s.firstSetupCheck(r, state)
	check.OK = check.OK && state.Step == 3 && s.store.GetSetting("setup_protocols", "") == strings.Join(state.Selected, ",")
	return check
}
