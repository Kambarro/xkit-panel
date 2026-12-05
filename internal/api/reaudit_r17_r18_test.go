package api

// reaudit_r17_r18_test.go — MTU-пакет:
// R-17: старт панели «досинхронизирует» MTU для Hysteria2 (UDP), где MTU через
// конфиг не применяется, и пишет ложное событие mtu/ok.
// R-18: проба MTU возвращает ok=true и path_mtu=min, даже если ни один DF-пинг
// не прошёл (best инициализирован минимумом, флага успеха нет).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR17HysteriaStartupMTUDoesNotClaimSuccess(t *testing.T) {
	srv, st, _ := setupMTUApplyTest(t, 0)
	if _, err := st.DB().Exec(`UPDATE nodes SET tunnel='hysteria2', tunnel_cfg=? WHERE id='node-mtu'`,
		`{"sni":"node.example.com","hy2Pass":"test-only"}`); err != nil {
		t.Fatal(err)
	}
	srv.SyncNodeMTUs()
	evs, err := st.RecentEvents(200)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev["kind"] == "mtu" && ev["severity"] == "ok" {
			t.Fatalf("старт панели объявил MTU подтверждённым на обоих концах для Hysteria2 (UDP), где MTU не применяется: %v", ev["message"])
		}
	}
}

func TestR18MTUProbeFailsWhenAllPingsFail(t *testing.T) {
	srv, _, _ := setupMTUApplyTest(t, 1280)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ping"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	w := httptest.NewRecorder()
	srv.probeNodeMTU(w, httptest.NewRequest(http.MethodPost, "/api/nodes/mtu-probe", strings.NewReader(`{"id":"node-mtu"}`)))
	var resp struct {
		OK   bool `json:"ok"`
		Path int  `json:"path_mtu"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK {
		t.Fatalf("ни один DF-пинг не прошёл, а проба вернула ok=true path_mtu=%d", resp.Path)
	}
	// МТU не измерен: path_mtu не должен выдаваться за результат
	if resp.Path != 0 {
		t.Fatalf("path_mtu=%d при нуле успешных пингов — это не измерение", resp.Path)
	}
}