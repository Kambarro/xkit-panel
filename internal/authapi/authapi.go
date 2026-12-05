// Package authapi — смена пароля администратора (этап 1.4, шаг D5).
// Логика перенесена из internal/api; работа с сессией и хэшем — через
// инъекции, чтобы пакет не зависел от *api.Server.
package authapi

import (
	"encoding/json"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики домена аутентификации панели.
type API struct {
	Store *store.Store

	AuthUser       func(r *http.Request) string
	AuthMustChange func(username string) bool
	AuthChange     func(username, newPassword string) error
	VerifyPassword func(plain, hash string) bool
}

// Deps — зависимости домена.
type Deps = API

// New — конструктор.
func New(d Deps) *API { a := d; return &a }

func (a *API) authUser(r *http.Request) string {
	if a.AuthUser == nil {
		return ""
	}
	return a.AuthUser(r)
}

func (a *API) authMustChange(u string) bool {
	if a.AuthMustChange == nil {
		return false
	}
	return a.AuthMustChange(u)
}

func (a *API) authChange(u, p string) error {
	if a.AuthChange == nil {
		return nil
	}
	return a.AuthChange(u, p)
}

func (a *API) verifyPassword(plain, hash string) bool {
	if a.VerifyPassword == nil {
		return false
	}
	return a.VerifyPassword(plain, hash)
}

func (a *API) ChangePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
		First   bool   `json:"first"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if len(body.New) < 8 {
		http.Error(w, "new password min 8 chars", 400)
		return
	}
	// определяем пользователя из сессии (не доверяем телу запроса)
	username := a.authUser(r)
	if username == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var hash string
	if err := a.Store.DB().QueryRow(`SELECT pass_hash FROM admins WHERE username=?`, username).Scan(&hash); err != nil {
		http.Error(w, "admin not found", 500)
		return
	}
	if body.First && a.authMustChange(username) {
		// первый вход: сессия с одноразовым паролем — current не требуется
	} else if !a.verifyPassword(body.Current, hash) {
		http.Error(w, "current password wrong", http.StatusForbidden)
		return
	}
	if a.verifyPassword(body.New, hash) {
		http.Error(w, "новый пароль должен отличаться от текущего", 400)
		return
	}
	if err := a.authChange(username, body.New); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.SetSetting("pass_changed", "1")
	a.Store.AddEvent("password", "ok", "пароль админа изменён", "{}")
	httpx.WriteJSON(w, map[string]string{"ok": "true"})
}
