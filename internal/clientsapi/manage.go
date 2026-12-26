package clientsapi

// manage.go — удаление/включение/продление клиента (этап 1.4, шаг D1).
// Уроки сохранены: A-04 (единый путь отзыва), R-02 fail-closed при удалении,
// A-17 (ошибка revoke не коммитит enabled=0), R-01 (hy2 — оверрайд состояния).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// revoke — отзыв live-доступа: своя реализация пакета (access.go), не инъекция:
// иначе получился бы цикл api.RevokeClientAccess → clientsapi → api.
func (a *API) revoke(ctx context.Context, email string) error {
	return a.RevokeClientAccess(ctx, email)
}

func (a *API) syncHy2Overrides(ctx context.Context, ib *store.Inbound, override map[string]bool) (int, int, error) {
	if a.SyncHy2Overrides == nil {
		return 0, 0, fmt.Errorf("hy2 sync недоступен")
	}
	return a.SyncHy2Overrides(ctx, ib, override)
}

func (a *API) syncInboundUsers(r *http.Request, email, uuid string) {
	// AUDIT-5a: сводим к единой реализации syncInboundUsersCtx (access.go).
	// Прежний делегатор вызывал api/inbound_toggle.go:197 — вторую копию логики.
	a.syncInboundUsersCtx(r.Context(), email, uuid)
}

func (a *API) userProto(proto string) bool {
	if a.UserProto == nil {
		return false
	}
	return a.UserProto(proto)
}

func (a *API) addRollback(kind, sev, msg, entity, id, action string, before map[string]any) {
	if a.AddRollback != nil {
		a.AddRollback(kind, sev, msg, entity, id, action, before)
	}
}

func (a *API) DeleteClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	unlock, lockErr := a.Store.LockClientAccess(r.Context(), body.Email)
	if lockErr != nil {
		http.Error(w, "client unavailable", http.StatusServiceUnavailable)
		return
	}
	defer unlock()
	// A-04: единый application-service отзыва live-доступа (тот же путь, что у бота).
	// Сначала revoke (inbound users + AWG peer + assignments), потом DELETE clients.
	// R-02: fail-closed — при провале revoke строку НЕ удаляем и 200 не возвращаем,
	// иначе API сообщает «удалён», а креды остаются живыми. Повторный вызов безопасен.
	if err := a.revoke(r.Context(), body.Email); err != nil {
		a.Store.AddEvent("client_deleted", "error",
			fmt.Sprintf("клиент %s: удаление отменено, доступ мог сохраниться. Ошибка отзыва доступа: %v", body.Email, err),
			fmt.Sprintf(`{"email":%q}`, body.Email))
		http.Error(w, "не удалось отозвать доступ: "+err.Error(), 500)
		return
	}
	cl, _ := a.Store.GetClient(body.Email)
	if _, err := a.Store.DB().Exec(`DELETE FROM clients WHERE email=?`, body.Email); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.DeleteTrafficTotal("client", body.Email) // lifetime-трафик удалённого клиента
	if a.ctrlC() != nil {
		a.ctrlC().SyncRulesNow(r.Context())
	}
	if cl != nil {
		a.addRollback("client_deleted", "ok", "клиент "+body.Email+" удалён", "client", body.Email, "delete", map[string]any{"email": cl.Email, "uuid": cl.UUID, "name": cl.Name, "sub_id": cl.SubID, "country": cl.Country, "country_code": cl.CountryCode, "enabled": cl.Enabled, "quota_bytes": cl.QuotaBytes, "expiry": cl.Expiry})
	} else {
		a.Store.AddEvent("client_deleted", "ok", "клиент "+body.Email+" удалён", "{}")
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "deleted": body.Email})
}

func (a *API) ToggleClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email   string `json:"email"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	unlock, lockErr := a.Store.LockClientAccess(r.Context(), body.Email)
	if lockErr != nil {
		http.Error(w, "client unavailable", http.StatusServiceUnavailable)
		return
	}
	defer unlock()
	var uuid string
	var en int
	err := a.Store.DB().QueryRow(`SELECT uuid,enabled FROM clients WHERE email=?`, body.Email).Scan(&uuid, &en)
	if err != nil {
		http.Error(w, "client not found", 404)
		return
	}

	if a.XrayAvailable() {
		ibs, _ := a.Store.AllInbounds()
		// A-17: при disable собираем ошибки отзыва live-доступа. Прежде
		// RemoveUser/syncHysteria2Access ошибки логировались/игнорировались,
		// после чего enabled=0 коммитился как успешный — при transient gRPC
		// failure listener/user оставался активным. Теперь реальная ошибка
		// revoke → 500, enabled не меняется (retry на следующем toggle/enforce).
		var revokeErrs []string
		for _, ib := range ibs {
			if !a.userProto(ib.Protocol) {
				continue
			}
			// hy2: пересоздание clients[] (аудит #2). R-01: строка БД ещё не
			// отражает toggle (запись ниже), поэтому состояние клиента
			// передаём оверрайдом: disable — убрать, enable — добавить.
			if ib.Protocol == "hysteria2" || ib.Protocol == "hysteria" {
				if ib.Enabled {
					if _, _, err := a.syncHy2Overrides(r.Context(), &ib, map[string]bool{body.Email: body.Enabled}); err != nil {
						revokeErrs = append(revokeErrs, fmt.Sprintf("hy2 %s: %v", ib.Tag, err))
					}
				}
				continue
			}
			if body.Enabled {
				if !ib.Enabled {
					continue
				}
				flow := ""
				if (ib.Network == "tcp" || ib.Network == "") && (ib.Security == "reality" || ib.Security == "tls") {
					flow = "xtls-rprx-vision"
				}
				a.XrayAddUserProto(r.Context(), ib.Tag, body.Email, uuid, flow, ib.Protocol)
			} else {
				if err := a.XrayRemoveUser(r.Context(), ib.Tag, body.Email); err != nil {
					es := err.Error()
					// не фатально: юзера не было в этом inbound (идемпотентно)
					if !strings.Contains(es, "not found") && !strings.Contains(es, "already") && !strings.Contains(es, "not enough information") {
						revokeErrs = append(revokeErrs, fmt.Sprintf("%s: %v", ib.Tag, err))
					}
				}
			}
		}
		if !body.Enabled && len(revokeErrs) > 0 {
			a.Store.AddEvent("client_toggle", "error",
				fmt.Sprintf("клиент %s: не удалось отозвать доступ, клиент не отключён: %s", body.Email, strings.Join(revokeErrs, "; ")),
				fmt.Sprintf(`{"email":%q}`, body.Email))
			http.Error(w, "не удалось отозвать доступ: "+strings.Join(revokeErrs, "; "), 500)
			return
		}
	}
	en = 0
	if body.Enabled {
		en = 1
	}
	if _, err := a.Store.DB().Exec(`UPDATE clients SET enabled=?, updated_at=strftime('%s','now') WHERE email=?`, en, body.Email); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	state := "отключён"
	if body.Enabled {
		state = "включён"
	} else if a.RevokeAWGFlows != nil {
		a.RevokeAWGFlows(body.Email)
	}
	a.Store.AddEvent("client_toggle", "ok", fmt.Sprintf("клиент %s %s", body.Email, state), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "email": body.Email, "enabled": body.Enabled})
}

func (a *API) RenewClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email        string `json:"email"`
		ExpiryDays   *int   `json:"expiry_days"`   // ДОБАВИТЬ дней к текущему сроку (0 = бессрочно)
		DaysLeft     *int   `json:"days_left"`     // УСТАНОВИТЬ остаток: expiry = сегодня + N (0 = бессрочно)
		ExpiryDate   string `json:"expiry_date"`   // точная дата YYYY-MM-DD
		NoExpiry     bool   `json:"no_expiry"`     // сделать бессрочным
		QuotaGB      *int   `json:"quota_gb"`      // nil = не менять; 0 = безлимит
		ResetUsed    bool   `json:"reset_used"`    // сбросить использованный трафик
		SettingsOnly bool   `json:"settings_only"` // editing one field is not a renewal
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	if body.ExpiryDays != nil && (*body.ExpiryDays < 0 || *body.ExpiryDays > 3650) {
		http.Error(w, "expiry_days: допустимо 0–3650", 400)
		return
	}
	if body.DaysLeft != nil && (*body.DaysLeft < 0 || *body.DaysLeft > 3650) {
		http.Error(w, "days_left: допустимо 0–3650", 400)
		return
	}
	if body.QuotaGB != nil && (*body.QuotaGB < 0 || *body.QuotaGB > 102400) {
		http.Error(w, "quota_gb: допустимо 0–102400", 400)
		return
	}
	if body.SettingsOnly {
		// Reset is an explicit action, never a side effect of leaving an input.
		edits := 0
		for _, set := range []bool{body.QuotaGB != nil, body.DaysLeft != nil, body.NoExpiry, body.ResetUsed} {
			if set {
				edits++
			}
		}
		if edits != 1 || body.ExpiryDays != nil || body.ExpiryDate != "" {
			http.Error(w, "Измените один параметр", 400)
			return
		}
	}
	unlock, lockErr := a.Store.LockClientAccess(r.Context(), body.Email)
	if lockErr != nil {
		http.Error(w, "client unavailable", http.StatusServiceUnavailable)
		return
	}
	defer unlock()
	var curExpiry, curQuota int64
	if err := a.Store.DB().QueryRow(`SELECT expiry, quota_bytes FROM clients WHERE email=?`, body.Email).Scan(&curExpiry, &curQuota); err != nil {
		http.Error(w, "клиент не найден", 404)
		return
	}
	expiry := curExpiry
	quota := curQuota
	switch {
	case body.NoExpiry:
		expiry = 0
	case body.ExpiryDate != "":
		t, err := time.ParseInLocation("2006-01-02", body.ExpiryDate, time.Local)
		if err != nil {
			http.Error(w, "expiry_date: ожидается YYYY-MM-DD", 400)
			return
		}
		expiry = t.Add(24*time.Hour - time.Second).Unix() // конец выбранного дня
	case body.DaysLeft != nil:
		if *body.DaysLeft == 0 {
			expiry = 0
		} else {
			expiry = time.Now().AddDate(0, 0, *body.DaysLeft).Unix()
		}
	case body.ExpiryDays != nil:
		if *body.ExpiryDays == 0 {
			expiry = 0
		} else {
			// ВАЖНО: добавляем к текущему сроку, а не считаем от сегодня —
			// иначе продление «съедало» уже оплаченные дни.
			base := curExpiry
			if base < time.Now().Unix() {
				base = time.Now().Unix()
			}
			expiry = time.Unix(base, 0).AddDate(0, 0, *body.ExpiryDays).Unix()
		}
	}
	if body.QuotaGB != nil {
		quota = int64(*body.QuotaGB) * 1024 * 1024 * 1024
	}
	if body.ResetUsed {
		var sample store.QuotaSample
		if a.QuotaBaseline != nil {
			sample = func(email string) (int64, int64, bool) { return a.QuotaBaseline(r.Context(), email) }
		}
		var err error
		if body.SettingsOnly {
			err = a.Store.ResetClientUsage(body.Email, sample)
		} else {
			err = a.Store.RenewClientQuota(body.Email, expiry, quota, sample)
		}
		if err != nil {
			http.Error(w, "renew client: "+err.Error(), 500)
			return
		}
	} else if body.SettingsOnly {
		// A concurrent renewal may have changed the other field since the read.
		q, value := `UPDATE clients SET expiry=?,updated_at=unixepoch() WHERE email=? RETURNING expiry,quota_bytes`, expiry
		if body.QuotaGB != nil {
			q, value = `UPDATE clients SET quota_bytes=?,updated_at=unixepoch() WHERE email=? RETURNING expiry,quota_bytes`, quota
		}
		if err := a.Store.DB().QueryRowContext(r.Context(), q, value, body.Email).Scan(&expiry, &quota); err != nil {
			http.Error(w, "Не удалось сохранить параметр", 500)
			return
		}
	} else {
		if err := a.execQuery(`UPDATE clients SET expiry=?, quota_bytes=?, enabled=1, updated_at=strftime('%s','now') WHERE email=?`, expiry, quota, body.Email); err != nil {
			http.Error(w, "renew client: "+err.Error(), 500)
			return
		}
	}
	// Only an explicit renewal may reactivate a user.
	if !body.SettingsOnly && a.XrayAvailable() {
		var uuid string
		a.Store.DB().QueryRow(`SELECT uuid FROM clients WHERE email=?`, body.Email).Scan(&uuid)
		a.syncInboundUsers(r, body.Email, uuid)
	}
	if body.SettingsOnly {
		message := "Обновлены лимиты: " + body.Email
		if body.ResetUsed {
			message = "Сброшен трафик: " + body.Email
		}
		a.Store.AddEvent("client_settings", "ok", message, "{}")
	} else {
		a.Store.AddEvent("client_renew", "ok", "клиент "+body.Email+" продлён", "{}")
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "email": body.Email, "expiry": expiry, "quota_bytes": quota})
}

// SetNote — POST /api/clients/note {email, note}: комментарий к клиенту (как note у нод).
func (a *API) SetNote(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		Note  string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	body.Note = strings.TrimSpace(body.Note)
	if len([]rune(body.Note)) > 500 {
		http.Error(w, "note: максимум 500 символов", 400)
		return
	}
	res, err := a.Store.DB().Exec(`UPDATE clients SET note=?, updated_at=strftime('%s','now') WHERE email=?`, body.Note, body.Email)
	if err != nil {
		http.Error(w, "note: "+err.Error(), 500)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		http.Error(w, "клиент не найден", 404)
		return
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "note": body.Note})
}

func (a *API) execQuery(query string, args ...any) error {
	if a.Exec == nil {
		return fmt.Errorf("exec недоступен")
	}
	return a.Exec(query, args...)
}
