package main

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestPrivatePanelFiles(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	au := auth.New(st)
	user := "operator"
	pass := randHex(20)
	if ok, err := au.EnsureAdmin(user, pass); err != nil || !ok {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if !au.Login(rec, httptest.NewRequest("POST", "/lab/login", nil), user, pass) {
		t.Fatal("login")
	}
	cookie := rec.Result().Cookies()[0]
	mux := http.NewServeMux()
	mux.Handle("/lab/", privatePanel("/lab", au, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "panel") })))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	handler := canonicalRequests(mux)
	request := func(path, method string, withCookie bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if withCookie {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if strings.HasPrefix(path, "/lab/") && (!strings.Contains(w.Header().Get("Cache-Control"), "no-store") || w.Header().Get("Referrer-Policy") != "no-referrer") {
			t.Fatal(path, w.Code, "cache or referrer")
		}
		return w
	}
	hidden := func(path string, withCookie bool) {
		t.Helper()
		for _, method := range []string{"GET", "HEAD"} {
			w := request(path, method, withCookie)
			if w.Code != 404 || w.Header().Get("Location") != "" || w.Body.Len() > 0 {
				t.Fatal(path, method, w.Code, "private resource disclosed")
			}
		}
	}
	names := []string{"manifest.json"}
	for _, path := range []string{"/lab/guide/../index.html", "/lab//guide/view.js", "/lab/./manifest.json", "/lab/guide/%2e%2e/login"} {
		hidden(path, false)
		hidden(path, true)
	}
	files, err := fs.ReadDir(webFS, "web/guide")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		names = append(names, "guide/"+f.Name())
	}
	for _, name := range names {
		hidden("/lab/"+name, false)
		hidden("/lab/"+name, true)
	}
	if w := request("/lab/", "GET", true); w.Header().Get("Location") != "/lab/setup-password" {
		t.Fatal("must change first")
	}
	if w := request("/lab/", "GET", false); w.Header().Get("Location") != "/lab/login" {
		t.Fatal("login redirect")
	}
	pass = randHex(20)
	if err := au.ChangePassword(user, pass); err != nil {
		t.Fatal(err)
	}
	if w := request("/lab/", "GET", true); w.Body.String() != "panel" {
		t.Fatal("panel unavailable")
	}
	for _, name := range names {
		hidden("/"+name, true)
		hidden("/other/"+name, true)
		path := "/lab/" + name
		for _, method := range []string{"GET", "HEAD"} {
			w := request(path, method, true)
			if w.Code != 200 || w.Header().Get("Content-Type") == "" || (method == "GET") != (w.Body.Len() > 0) {
				t.Fatal(path, method, w.Code)
			}
		}
		if request(path, "POST", true).Code == 200 {
			t.Fatal(path, "POST")
		}
	}
	for _, path := range []string{"/lab/login.html", "/lab/setup-password.html", "/lab/index.html", "/lab/static/mockup.html", "/lab/guide/", "/lab/static/", "/lab/guide/../index.html", "/lab/guide/none.webp"} {
		hidden(path, true)
	}
	logout := httptest.NewRequest("POST", "/lab/logout", nil)
	logout.AddCookie(cookie)
	au.Logout(httptest.NewRecorder(), logout)
	hidden("/lab/guide/setup.webp", true)
	rec = httptest.NewRecorder()
	if !au.Login(rec, httptest.NewRequest("POST", "/lab/login", nil), user, pass) {
		t.Fatal("second sign-in")
	}
	cookie = rec.Result().Cookies()[0]
	if w := request("/lab/guide/view.js", "GET", true); w.Code != 200 {
		t.Fatal("new session unavailable")
	}
	if _, err := st.DB().Exec(`UPDATE sessions SET expires=?`, time.Now().Unix()-1); err != nil {
		t.Fatal(err)
	}
	hidden("/lab/guide/view.js", true)
}
