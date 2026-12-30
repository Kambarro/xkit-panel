package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Группы доступа/тарифы (P1 #8, Remnawave internal squads / Kitsune группы).
// группа = набор inbounds (протоколов) + дефолтные лимиты. Bulk-назначение клиентов.
// Подписка клиента фильтруется по inbounds группы (если задана) — тариф «семья/премиум».

// listSquads — GET /api/squads.
func (s *Server) listSquads(w http.ResponseWriter, r *http.Request) {
	squads, err := s.store.AllSquads()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if squads == nil {
		squads = []store.Squad{}
	}
	// добавим count клиентов каждой группы
	type sqView struct {
		store.Squad
		Clients int `json:"clients"`
	}
	var out []sqView
	for _, sq := range squads {
		cls, _ := s.store.SquadClients(sq.ID)
		out = append(out, sqView{sq, len(cls)})
	}
	if out == nil {
		out = []sqView{}
	}
	writeJSON(w, out)
}

// saveSquad — POST /api/squads {id?, name, inbounds, country, hwid_limit, quota_gb, expiry_days, autorenew_mode}.
func (s *Server) saveSquad(w http.ResponseWriter, r *http.Request) {
	var sq store.Squad
	if err := json.NewDecoder(r.Body).Decode(&sq); err != nil || sq.Name == "" {
		http.Error(w, "name required", 400)
		return
	}
	if sq.ID == "" {
		sq.ID = "squad-" + randHex(4)
	}
	if sq.Autorenew == "" {
		sq.Autorenew = "none"
	}
	if err := s.store.UpsertSquad(sq); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.store.AddEvent("squad", "ok", "группа "+sq.Name+" сохранена", "{}")
	writeJSON(w, map[string]any{"ok": true, "squad": sq})
}

// deleteSquad — POST /api/squads/delete {id}.
func (s *Server) deleteSquad(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		http.Error(w, "id required", 400)
		return
	}
	if err := s.store.DeleteSquad(body.ID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.store.AddEvent("squad", "ok", "группа удалена (клиенты отвязаны)", "{}")
	writeJSON(w, map[string]any{"ok": true})
}

// assignSquad — POST /api/squads/assign {email, squad_id}: назначить клиента в группу
// + применить дефолты группы (hwid/quota/expiry/autorenew/country).
func (s *Server) assignSquad(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email   string `json:"email"`
		SquadID string `json:"squad_id"` // "" = убрать из группы
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	if status, err := s.assignClientSquad(r, body.Email, body.SquadID, true); err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	s.store.AddEvent("squad", "ok", fmt.Sprintf("клиент %s → группа %s", body.Email, body.SquadID), "{}")
	writeJSON(w, map[string]any{"ok": true, "email": body.Email, "squad_id": body.SquadID})
}

func (s *Server) assignClientSquad(r *http.Request, email, id string, applyDefaults bool) (int, error) {
	unlock, err := s.store.LockClientAccess(r.Context(), email)
	if err != nil {
		return 503, fmt.Errorf("client unavailable")
	}
	defer unlock()
	var sq *store.Squad
	if applyDefaults && id != "" {
		sq, err = s.store.GetSquad(id)
		if err != nil || sq == nil {
			return 409, fmt.Errorf("Группа недоступна")
		}
	}
	var uuid, oldID string
	err = s.store.DB().QueryRow(`SELECT uuid,squad_id FROM clients WHERE email=?`, email).Scan(&uuid, &oldID)
	if err == sql.ErrNoRows {
		return 404, fmt.Errorf("client not found")
	}
	if err != nil {
		return 500, fmt.Errorf("не удалось определить текущую группу: %w", err)
	}
	if err := s.store.CompareAndSetClientSquad(email, uuid, oldID, id); err != nil {
		return 500, err
	}
	err = s.syncClientInboundAccess(r, email, uuid)
	if err == nil && sq != nil {
		err = s.applyClientGroupDefaults(email, uuid, sq)
	} else if err == nil {
		// При массовом назначении и отвязке подтверждаем только членство, без смены лимитов.
		var ok bool
		err = s.store.DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM clients WHERE email=? AND uuid=? AND squad_id=?
			AND (squad_id='' OR EXISTS(SELECT 1 FROM squads WHERE id=clients.squad_id)))`, email, uuid, id).Scan(&ok)
		if err == nil && !ok {
			err = fmt.Errorf("клиент или группа изменились")
		}
	}
	if err == nil {
		return 200, nil
	}
	rollbackErr := s.store.CompareAndSetClientSquad(email, uuid, id, oldID)
	if rollbackErr == nil {
		rollbackErr = s.syncClientInboundAccess(r, email, uuid)
	}
	if rollbackErr != nil {
		err = fmt.Errorf("%w; откат выполнен не полностью: %v", err, rollbackErr)
	}
	if applyDefaults {
		err = fmt.Errorf("не удалось применить права доступа группы: %w", err)
	}
	if s.xray == nil {
		return http.StatusServiceUnavailable, err
	}
	return http.StatusBadGateway, err
}

// A single write prevents a partially applied tariff if one limit is rejected.
// Keep the old country when the group has no country preference.
func (s *Server) applyClientGroupDefaults(email, uuid string, sq *store.Squad) error {
	var quota, expiry int64
	if sq.QuotaGB > 0 {
		quota = int64(sq.QuotaGB) << 30
	}
	if sq.ExpiryDays > 0 {
		expiry = time.Now().AddDate(0, 0, sq.ExpiryDays).Unix()
	}
	code, _ := s.store.LookupCountryCode(sq.Country)
	inbounds, _ := json.Marshal(sq.Inbounds)
	res, err := s.store.DB().Exec(`UPDATE clients SET hwid_limit=?,quota_bytes=?,expiry=?,
  autorenew_mode=?,autorenew_days=30,autorenew_reset_traffic=0,last_renew_at=0,
  country=CASE WHEN ?='' THEN country ELSE ? END,
  country_code=CASE WHEN ?='' THEN country_code ELSE ? END,updated_at=unixepoch()
  WHERE email=? AND uuid=? AND squad_id=? AND EXISTS(
    SELECT 1 FROM squads WHERE id=clients.squad_id AND hwid_limit=? AND quota_gb=?
      AND expiry_days=? AND autorenew_mode=? AND country=? AND inbounds=?)`,
		sq.HWIDLimit, quota, expiry, sq.Autorenew, sq.Country, sq.Country, sq.Country, code, email, uuid, sq.ID,
		sq.HWIDLimit, sq.QuotaGB, sq.ExpiryDays, sq.Autorenew, sq.Country, string(inbounds))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("клиент или группа изменились")
	}
	return nil
}

// bulkAssignSquad — POST /api/squads/bulk {squad_id, emails[]}: массовое назначение.
func (s *Server) bulkAssignSquad(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SquadID string   `json:"squad_id"`
		Emails  []string `json:"emails"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	n := 0
	var syncFailures []string
	for _, email := range body.Emails {
		if status, err := s.assignClientSquad(r, email, body.SquadID, false); err != nil {
			if status != http.StatusNotFound {
				syncFailures = append(syncFailures, email+": "+err.Error())
			}
			continue
		}
		n++
	}
	s.store.AddEvent("squad", "ok", fmt.Sprintf("групповое назначение: %d клиентов → группа %s", n, body.SquadID), "{}")
	if len(syncFailures) > 0 {
		status := http.StatusBadGateway
		if s.xray == nil {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, fmt.Sprintf("не всех клиентов удалось добавить в группу. Добавлено: %d. Ошибки: %s", n, strings.Join(syncFailures, "; ")), status)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "assigned": n})
}
