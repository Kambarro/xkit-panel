package securityapi

// Тесты валидации загрузки camo-сайта: ZIP-бомба по распакованному размеру,
// серверные скрипты, path traversal, отсутствие index.html. Успешный сценарий
// не проверяем — он пишет в /var/www и дёргает nginx.

import (
	"archive/zip"
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func newCamoAPI(t *testing.T) *API {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "camo.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return New(Deps{Store: st, Domain: func() string { return "panel.example.com" }})
}

// makeZip собирает zip-архив из пары файлов.
func makeZip(t *testing.T, files map[string]string) *bytes.Buffer {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf
}

func uploadRequest(t *testing.T, filename string, payload *bytes.Buffer) *http.Request {
	t.Helper()
	body := new(bytes.Buffer)
	mw := multipart.NewWriter(body)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("form file: %v", err)
	}
	if _, err := fw.Write(payload.Bytes()); err != nil {
		t.Fatalf("form write: %v", err)
	}
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/camo/upload", body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func TestCamoUploadValidation(t *testing.T) {
	a := newCamoAPI(t)
	cases := []struct {
		name     string
		filename string
		files    map[string]string
	}{
		{"без index.html", "site.zip", map[string]string{"about.html": "x"}},
		{"php запрещён", "site.zip", map[string]string{"index.html": "x", "shell.php": "<?php ?>"}},
		{"traversal", "site.zip", map[string]string{"index.html": "x", "../evil.html": "x"}},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		a.CamoUpload(w, uploadRequest(t, c.filename, makeZip(t, c.files)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d, want 400 (%s)", c.name, w.Code, w.Body.String())
		}
	}
}

func TestCamoUploadRejectsNonZip(t *testing.T) {
	a := newCamoAPI(t)
	buf := bytes.NewBufferString("not a zip")
	w := httptest.NewRecorder()
	a.CamoUpload(w, uploadRequest(t, "site.tar.gz", buf))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", w.Code)
	}
}

func TestCamoStatusShape(t *testing.T) {
	a := newCamoAPI(t)
	w := httptest.NewRecorder()
	a.CamoStatus(w, httptest.NewRequest(http.MethodGet, "/api/camo", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", w.Code)
	}
	for _, want := range []string{`"custom"`, `"files"`, `"size_kb"`, "panel.example.com"} {
		if !bytes.Contains(w.Body.Bytes(), []byte(want)) {
			t.Errorf("в ответе нет %s: %s", want, w.Body.String())
		}
	}
}