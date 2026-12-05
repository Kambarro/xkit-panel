package panelupdate

// Тесты примитивов сторожа после выноса из internal/api (этап 1.4).
// HTTP-обвязка (Server.PublishPendingRollback, panelUpdateResult) осталась в api
// и покрыта api-тестами; здесь — файловые контракты и health-проверка.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMarkerRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "marker.json")
	m := RollbackMarker{Timestamp: "2026-12-04T12:00:00Z", From: "1.3.0", To: "1.3.1", Reason: "health fail", Restored: true}
	if err := WriteRollbackMarker(p, m); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRollbackMarker(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.To != m.To || got.From != m.From || !got.Restored || got.Reason != m.Reason {
		t.Fatalf("прочитано %+v, ожидалось %+v", got, m)
	}
	if _, err := ReadRollbackMarker(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("отсутствующий маркер должен давать ошибку")
	}
}

func TestUpdateResultRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "result.json")
	r := UpdateResult{Status: "rolled_back", TargetVersion: "1.3.1", PreviousVersion: "1.3.0", Restored: true}
	if err := WriteUpdateResult(p, r); err != nil {
		t.Fatal(err)
	}
	got, err := ReadUpdateResult(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "rolled_back" || !got.Restored || got.TargetVersion != "1.3.1" {
		t.Fatalf("прочитано %+v", got)
	}
}

func TestBackupRestoreBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "panel")
	prev := filepath.Join(dir, "panel.prev")
	if err := os.WriteFile(bin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := BackupBinary(bin, prev); err != nil {
		t.Fatalf("BackupBinary: %v", err)
	}
	if data, err := os.ReadFile(prev); err != nil || string(data) != "OLD-BINARY" {
		t.Fatalf("копия .prev: data=%q err=%v", data, err)
	}
	// имитируем неудачное обновление: бинарь испорчен
	if err := os.WriteFile(bin, []byte("BROKEN"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBinary(prev, bin); err != nil {
		t.Fatalf("RestoreBinary: %v", err)
	}
	if data, _ := os.ReadFile(bin); string(data) != "OLD-BINARY" {
		t.Fatalf("после откката бинарь=%q, ожидался OLD-BINARY", data)
	}
}

func TestBackupBinaryRejectsMissingOrNonExec(t *testing.T) {
	dir := t.TempDir()
	if err := BackupBinary(filepath.Join(dir, "absent"), filepath.Join(dir, "x.prev")); err == nil {
		t.Fatal("отсутствующий бинарь должен давать ошибку")
	}
	plain := filepath.Join(dir, "notexec")
	if err := os.WriteFile(plain, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := BackupBinary(plain, filepath.Join(dir, "y.prev")); err == nil {
		t.Fatal("бинарь без exec-бита должен отклоняться")
	}
}

func TestCheckPanelHealth(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc(PanelHealthPath(), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"panel":"ok","version":"1.3.0"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if err := CheckPanelHealth(srv.URL+PanelHealthPath(), "1.3.0", 2*time.Second); err != nil {
		t.Fatalf("ожидался здоровый ответ: %v", err)
	}
	if err := CheckPanelHealth(srv.URL+PanelHealthPath(), "9.9.9", 2*time.Second); err == nil {
		t.Fatal("несовпадение версии должно считаться нездоровым")
	}
}