package doctorapi

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorNoBlindRestarts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", dir+"/calls")
	for _, cmd := range []string{"systemctl", "certbot", "nginx", "python3"} {
		if err := os.WriteFile(filepath.Join(dir, cmd), []byte("#!/bin/sh\necho called >> \"$TRACE\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	a := New(Deps{Domain: func() string { return "missing.invalid" }})
	for _, id := range []string{"cert", "sub", "camo", "xray"} {
		w := httptest.NewRecorder()
		a.Fix(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"`+id+`"}`)))
		if strings.Contains(w.Body.String(), `"ok":true`) {
			t.Error("unverified repair:", id)
		}
	}
	if _, err := os.Stat(dir + "/calls"); !os.IsNotExist(err) {
		t.Error("blind command executed")
	}
}
