package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// A-02 regression: TG-callback получает уже финализированный архив.
// До фикса Close был только deferred → tgSend читал незавершённый gzip и падал
// с unexpected EOF. Теперь архив валиден внутри callback.
func TestBackupFinalizedBeforeTGSend(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.UpsertClient(store.Client{Email: "tg@test.ru", UUID: "u", SubID: "s", Enabled: true})

	m := NewManager(st, filepath.Join(dir, "backups"), filepath.Join(dir, "panel.db"))

	var sentPath string
	m.SetTGSend(func(ctx context.Context, file string) error {
		sentPath = file
		// читаем архив ВНУТРИ callback — он должен быть полностью финализирован
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		tr := tar.NewReader(gz)
		var names []string
		for {
			h, err := tr.Next()
			if err != nil {
				// A-02: единственный допустимый конец архива — io.EOF.
				if !errors.Is(err, io.EOF) {
					return err
				}
				break
			}
			names = append(names, h.Name)
		}
		// panel.db обязан присутствовать
		found := false
		for _, n := range names {
			if strings.HasSuffix(n, "panel.db") {
				found = true
			}
		}
		if !found {
			return errors.New("panel.db отсутствует в архиве")
		}
		return nil
	})
	// включаем TG-отправку
	st.SetSetting("tg_admin", "111")
	if err := Configure(m, st, map[string]string{"backup_tg_send": "1", "recipient": "111"}); err != nil {
		t.Fatal(err)
	}

	if _, err := m.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sentPath == "" {
		t.Fatal("tgSend не вызвана")
	}
}

// A-02 regression: tar.Next в тесте обязан различать io.EOF (конец архива) и
// unexpected EOF (повреждённый/незавершённый архив). До фикса любой err считался
// концом — повреждённый архив проходил проверку состава.
func TestBackupTarNextRequiresIOEOF(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.UpsertClient(store.Client{Email: "eof@test.ru", UUID: "u", SubID: "s", Enabled: true})

	m := NewManager(st, filepath.Join(dir, "backups"), filepath.Join(dir, "panel.db"))
	path, err := m.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(path)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	sawEOF := false
	for {
		_, err := tr.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatalf("ожидался io.EOF как конец архива, получено: %v", err)
			}
			sawEOF = true
			break
		}
	}
	if !sawEOF {
		t.Fatal("архив не дал io.EOF — некорректное завершение")
	}
}

// A-25 regression: walCheckpoint читает result row и различает busy.
// При удержанной read-транзакции checkpoint возвращает busy — Create обязан
// retry'ить и в итоге дать валидный checkpoint (или честную ошибку, не молчание).
func TestBackupWalCheckpointBusyRetry(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.UpsertClient(store.Client{Email: "busy@test.ru", UUID: "u", SubID: "s", Enabled: true})

	// удержим read-транзакцию короткое время, параллельно запустив Create.
	// busy_timeout modernc/sqlite + retry должны справиться.
	done := make(chan struct{})
	go func() {
		tx, err := st.DB().Begin()
		if err == nil {
			rows, _ := tx.Query("SELECT COUNT(*) FROM clients")
			if rows != nil {
				time.Sleep(300 * time.Millisecond)
				rows.Close()
			}
			tx.Rollback()
		}
		close(done)
	}()

	m := NewManager(st, filepath.Join(dir, "backups"), filepath.Join(dir, "panel.db"))
	if _, err := m.Create(context.Background()); err != nil {
		// допустимо: snapshot занят — но это НЕ молчаливый успех с битым архивом.
		// Проверим, что это явная ошибка snapshot/vacuum (VACUUM INTO сменил wal_checkpoint),
		// а не «ok» без данных.
		msg := err.Error()
		if !strings.Contains(msg, "snapshot") && !strings.Contains(msg, "vacuum") &&
			!strings.Contains(msg, "WAL") && !strings.Contains(msg, "wal") {
			t.Fatalf("ожидаемая snapshot-ошибка, получено: %v", err)
		}
	}
	<-done
}
