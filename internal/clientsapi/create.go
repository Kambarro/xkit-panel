package clientsapi

// create.go — создание клиента и ручное назначение/failover (этап 1.4, шаг D4).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
)

// failover — перенос клиентов ноды (базовое per-user правило балансировщика).
func (a *API) failover(ctx context.Context, nodeID string) (int, error) {
	if a.FailoverFn == nil {
		return 0, fmt.Errorf("перенос клиентов недоступен")
	}
	return a.FailoverFn(ctx, nodeID, map[string]balancer.NodeLoad{})
}

// newUUID — UUID клиента (v4-подобный, crypto/rand).
func (a *API) newUUID() string {
	if a.NewUUID == nil {
		return util.RandomHex(16)
	}
	return a.NewUUID()
}

func (a *API) CreateClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email      string `json:"email"`
		Name       string `json:"name"`
		Country    string `json:"country"`
		ExpiryDays int    `json:"expiry_days"`
		QuotaGB    int    `json:"quota_gb"`
		HWIDLimit  int    `json:"hwid_limit"`
		Note       string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	// УРОК (владелец): соло-сервер — страна не спрашивается (нет нод = выход с мастера).
	// Страна обязательна только если есть ноды (каскад/country-select).
	// L-6 (аудит): поле в JSON — email, но фактически это техническое имя клиента
	// (см. ниже). Сообщение объясняет, что именно не введено и что делать.
	if body.Email == "" {
		http.Error(w, "не указано имя клиента (поле email) — введите латиница/цифры/._+-", 400)
		return
	}
	// УРОК (владелец): это ИМЯ, не email — не сбивать с толку. Имя = латиница/цифры/._+-
	// (технический идентификатор Xray user). Если не похоже на email — добавим суффикс
	// @xkit.local чтобы Xray routing по email работал (email-формат обязателен в ядре).
	body.Email = strings.TrimSpace(body.Email)
	body.Country = strings.TrimSpace(body.Country)
	// Диапазоны: кастомный ввод из UI/бота не должен создавать абсурдные сроки/лимиты.
	if body.ExpiryDays < 0 || body.ExpiryDays > 3650 {
		http.Error(w, "expiry_days: допустимо 0–3650 (0 = бессрочно)", 400)
		return
	}
	if body.HWIDLimit < 0 || body.HWIDLimit > 100 {
		http.Error(w, "hwid_limit: допустимо 0–100 (0 = безлимит)", 400)
		return
	}
	body.Note = strings.TrimSpace(body.Note)
	if len([]rune(body.Note)) > 500 {
		http.Error(w, "note: максимум 500 символов", 400)
		return
	}
	if body.Email != "" && !strings.Contains(body.Email, "@") {
		// простое имя → технический email-идентификатор (имя остаётся именем в UI)
		if body.Name == "" {
			body.Name = body.Email
		}
		body.Email = body.Email + "@xkit.local"
	}
	if !ValidClientEmail(body.Email) {
		http.Error(w, "invalid name (только латиница, цифры и . _ + -)", 400)
		return
	}
	// UUID
	uuid := a.newUUID()
	subID := util.RandomHex(8)
	var expiry int64
	if body.ExpiryDays > 0 {
		expiry = time.Now().AddDate(0, 0, body.ExpiryDays).Unix()
	}
	var quota int64
	if body.QuotaGB > 0 {
		quota = int64(body.QuotaGB) * 1024 * 1024 * 1024
	}

	// country_code из нод. УРОК (владелец): соло (нет нод) — страна не нужна,
	// клиент выходит с мастера (catch-all direct). Каскад — страна обязательна.
	var code uint32
	var nodeCount int
	a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&nodeCount)
	if nodeCount > 0 {
		// "any"/пусто = без привязки: балансировщик выберет лучшую ноду из всех стран.
		if body.Country == "" || strings.EqualFold(body.Country, "any") {
			body.Country = "any"
		} else {
			// канон country_codes (QA BUG-1/7: nodes.country_code рассинхронизирован)
			code, _ = a.Store.LookupCountryCode(body.Country)
			var nc int
			a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE country=? AND enabled=1`, body.Country).Scan(&nc)
			if code == 0 || nc == 0 {
				http.Error(w, "unknown country (нет нод в стране "+body.Country+")", 400)
				return
			}
		}
	}

	// AUDIT-1: проверка email и вставка должны быть одной SQLite-операцией.
	// Отдельный GetClient → UpsertClient допускал гонку двух create-запросов,
	// а UpsertClient перезаписывает UUID/subID при конфликте.
	cl := store.Client{Email: body.Email, UUID: uuid, SubID: subID, Name: body.Name, Country: body.Country, CountryCode: code, Expiry: expiry, QuotaBytes: quota, Enabled: true}
	created, err := a.Store.InsertClientIfAbsent(cl)
	if err != nil {
		http.Error(w, "save client: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !created {
		http.Error(w, "client already exists", http.StatusConflict)
		return
	}
	if body.HWIDLimit > 0 {
		a.Store.SetClientHWIDLimit(body.Email, body.HWIDLimit)
	}
	if body.Note != "" {
		if _, err := a.Store.DB().Exec(`UPDATE clients SET note=? WHERE email=?`, body.Note, body.Email); err != nil {
			http.Error(w, "note: "+err.Error(), 500)
			return
		}
	}
	// A-03: единый application-service provisioning'а (тот же путь, что у бота).
	// AddUser во все inbound + AWG peer + PushAssignment (каскад).
	if err := a.ProvisionClientAccess(r.Context(), body.Email); err != nil {
		// Удаляем только запись с теми UUID/subID, что создал этот запрос.
		// Если запись уже заменили/удалили, не трогаем чужое состояние.
		deleted, cleanupErr := a.Store.DeleteClientIfCredentials(body.Email, uuid, subID)
		msg := "provisioning failed: " + err.Error()
		if cleanupErr != nil {
			msg += "; cleanup failed: " + cleanupErr.Error()
		} else if !deleted {
			msg += "; созданная запись уже изменилась и не удалена"
		}
		http.Error(w, msg, http.StatusInternalServerError)
		return
	}
	// Assign-результат для ответа (ProvisionClientAccess уже сделал push).
	var assign *store.Assignment
	if a.ctrlC() != nil && nodeCount > 0 {
		assign, _ = a.Store.GetAssignment(body.Email, body.Country)
	}
	a.Store.AddEvent("client_created", "ok", fmt.Sprintf("клиент %s создан (%s)", body.Name, body.Country), fmt.Sprintf(`{"email":%q}`, body.Email))
	httpx.WriteJSON(w, map[string]any{"client": cl, "assignment": assign, "uuid": uuid, "sub_id": subID})
}

func (a *API) AssignClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email   string `json:"email"`
		Country string `json:"country"`
		NodeID  string `json:"node_id"` // опционально: конкретная нода
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	// УРОК (QA BUG-6): валидация ДО записи — иначе 500 FK и сиротские правила в xray.
	body.Email = strings.TrimSpace(body.Email)
	body.Country = strings.TrimSpace(body.Country)
	if body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	cl, _ := a.Store.GetClient(body.Email)
	if cl == nil {
		http.Error(w, "client not found", 404)
		return
	}
	if body.Country != "" && !strings.EqualFold(body.Country, "any") {
		code, _ := a.Store.LookupCountryCode(body.Country)
		var nc int
		a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE country=? AND enabled=1`, body.Country).Scan(&nc)
		if code == 0 || nc == 0 {
			http.Error(w, "unknown country (нет нод в стране "+body.Country+")", 400)
			return
		}
	}
	if a.ctrlC() == nil {
		http.Error(w, "не удалось назначить ноду: контроллер или Xray недоступен", http.StatusServiceUnavailable)
		return
	}
	asg, err := a.ctrlC().PushAssignment(r.Context(), body.Email, body.Country)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	httpx.WriteJSON(w, map[string]any{"assignment": asg})
}

func (a *API) FailoverNode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if a.ctrlC() == nil || !a.XrayAvailable() {
		http.Error(w, "перенос клиентов недоступен: нет связи с контроллером или Xray", http.StatusServiceUnavailable)
		return
	}
	// УРОК (QA BUG-10): несуществующая нода → 404, без мусорного события node_down.
	if n := a.getNode(body.NodeID); n == nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	// пометить ноду down
	a.Store.SetNodeHealth(body.NodeID, "down", 3)
	a.Store.AddEvent("node_down", "error", fmt.Sprintf("нода %s вручную помечена как недоступная", body.NodeID), "{}")
	// failover клиентов (базовое per-user правило, без cs-слоя)
	moved, err := a.failover(r.Context(), body.NodeID)
	// УРОК XKIT (никаких молчаливых ошибок): фиксируем результат failover в events,
	// ошибку не глотаем — возвращаем в ответе и пишем событие.
	if err != nil {
		a.Store.AddEvent("failover_error", "error", fmt.Sprintf("не удалось перенести клиентов с ноды %s: %v", body.NodeID, err), "{}")
	} else {
		a.Store.AddEvent("failover", "ok", fmt.Sprintf("нода %s недоступна, перенесено клиентов: %d", body.NodeID, moved), "{}")
	}
	// sync rules через controller
	a.ctrlC().SyncRulesNow(r.Context())
	httpx.WriteJSON(w, map[string]any{"node": body.NodeID, "status": "down", "moved": moved, "failover": "done", "err": fmt.Sprint(err)})
}

func ValidClientEmail(s string) bool {
	if len(s) == 0 || len(s) > 64 || !strings.Contains(s, "@") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '_' || r == '@' || r == '+' || r == '-') {
			return false
		}
	}
	return true
}

func (a *API) getNode(id string) *store.Node {
	if a.GetNode == nil {
		return nil
	}
	return a.GetNode(id)
}
