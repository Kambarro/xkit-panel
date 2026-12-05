package api

import (
	"fmt"
	"os"
	"testing"
)

// /proc/self/fd разрешает чтение открытого конфига, но не создание temp-файла.
// Это воспроизводит EROFS/EACCES даже при запуске тестов от root.
func readOnlyMasterConfig(t *testing.T) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "master-*.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"inbounds":[],"outbounds":[]}`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	old := masterConfigPath
	masterConfigPath = fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	t.Cleanup(func() { masterConfigPath = old })
}

func TestAWGOutboundWriteFailureIsNotOK(t *testing.T) {
	st := testStoreAPI(t)
	readOnlyMasterConfig(t)
	srv := NewServer(st, nil, "test", "vpn.example.com")

	srv.setMasterOutboundSOCKS("node-read-only", 1080)

	events, err := st.RecentEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	foundError := false
	for _, event := range events {
		if event["kind"] != "awg_cascade" {
			continue
		}
		if event["severity"] == "ok" {
			t.Fatalf("ложное ok при незаписанном master config: %+v", event)
		}
		if event["severity"] == "error" {
			foundError = true
		}
	}
	if !foundError {
		t.Fatal("нет awg_cascade error при ошибке записи master config")
	}
}
