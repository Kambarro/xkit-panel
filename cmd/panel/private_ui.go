package main

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strings"

	"github.com/kambarro/xkit-panel/internal/auth"
)

func privateHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// ServeMux normalizes dot segments and repeated slashes with a redirect before
// dispatch. Reject those ambiguous request paths without reflecting a Location.
func canonicalRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.Contains(p, "//") || strings.Contains(p, "/./") || strings.Contains(p, "/../") ||
			strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") {
			privateHeaders(w)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Only the application entry point redirects to sign-in. Never expose the entire
// embedded filesystem: it also contains raw templates and development mockups.
func privatePanel(prefix string, au *auth.Auth, page http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privateHeaders(w)
		name, ok := strings.CutPrefix(r.URL.Path, prefix+"/")
		if !ok || prefix == "" || prefix == "/" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		user, change := au.PanelSession(r)
		if name == "" {
			switch {
			case user == "":
				http.Redirect(w, r, prefix+"/login", http.StatusFound)
			case change:
				http.Redirect(w, r, prefix+"/setup-password", http.StatusFound)
			default:
				page.ServeHTTP(w, r)
			}
			return
		}
		if user == "" || change {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if name == "manifest.json" {
			w.Header().Set("Content-Type", "application/manifest+json")
			if r.Method == http.MethodGet {
				if err := json.NewEncoder(w).Encode(map[string]string{
					"name": "XKIT Panel", "short_name": "XKIT", "start_url": prefix + "/",
					"display": "standalone", "background_color": "#0d1117", "theme_color": "#0d1117",
				}); err != nil {
					return
				}
			}
			return
		}
		serveGuide(w, r, name)
	})
}

func serveGuide(w http.ResponseWriter, r *http.Request, name string) {
	var contentType string
	switch name {
	case "guide/view.js":
		contentType = "text/javascript; charset=utf-8"
	case "guide/ru.md", "guide/en.md":
		contentType = "text/markdown; charset=utf-8"
	default:
		file, ok := strings.CutPrefix(name, "guide/")
		if !ok || !fs.ValidPath(file) || strings.Contains(file, "/") || !strings.HasSuffix(file, ".webp") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		contentType = "image/webp"
	}
	f, err := webFS.Open("web/" + name)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", contentType)
	if r.Method == http.MethodGet {
		if _, err := io.Copy(w, f); err != nil {
			return // Do not append error text to a partial image or module.
		}
	}
}
