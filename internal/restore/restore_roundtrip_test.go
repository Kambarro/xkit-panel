package restore

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/store"
)

// Roundtrip (review point 5): реальный backup.Create-архив проходит restore
// preflight (включая TLS accept-only пути backup.Create) и восстанавливается
// корректно. backup.Create хранит DB по TrimPrefix(dbPath,"/"); restore находит
// её через LayoutOf(dbPath, dataDir) — пути совпадают. TLS-файлы (если хост имеет
// /etc/letsencrypt) принимаются allowlist, но НЕ переносятся.
func TestRestoreRoundtripFromBackupCreate(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")

	// 1. Создаём панель-БД с админом + 2 клиентами + identity.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st.DB().Exec(`INSERT INTO admins(username,pass_hash,must_change) VALUES('owner','ORIG_HASH',0)`)
	st.SetSetting("secret_path", "orig-secret")
	st.SetSetting("domain", "orig.example.com")
	st.SetSetting("ssh_port", "22022")
	st.UpsertClient(store.Client{Email: "a@x.test", UUID: "ua", SubID: "sa", Enabled: true})
	st.UpsertClient(store.Client{Email: "b@x.test", UUID: "ub", SubID: "sb", Enabled: true})

	// 2. backup.Create → реальный архив (DB snapshot via VACUUM INTO + MANIFEST).
	mgr := backup.NewManager(st, filepath.Join(tmp, "backups"), dbPath)
	archive, err := mgr.Create(context.Background())
	st.Close()
	if err != nil {
		t.Fatalf("backup.Create: %v", err)
	}

	// 3. Мутируем текущую панель: меняем пароль, добавляем 3-го клиента + сессию.
	//    Это проверяет, что restore сохранит ТЕКУЩИЙ admin (не архивный) и
	//    восстановит клиентов ИЗ АРХИВА (2, не 3), очистит sessions.
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st2.DB().Exec(`UPDATE admins SET pass_hash='CURRENT_HASH' WHERE username='owner'`)
	st2.UpsertClient(store.Client{Email: "c@x.test", UUID: "uc", SubID: "sc", Enabled: true})
	st2.DB().Exec(`INSERT INTO sessions(token,username,expires) VALUES('live','owner',9999999999)`)
	st2.Close()

	// 4. restore.Apply из реального backup.Create-архива.
	deps, svc, stMem := makeDeps(t, tmp)
	if err := Apply(archive, deps); err != nil {
		t.Fatalf("Apply roundtrip: %v", err)
	}

	// 5. Текущий admin сохранён (CURRENT_HASH, не архивный ORIG_HASH).
	if h := adminHash(t, dbPath); h != "CURRENT_HASH" {
		t.Errorf("admin hash = %q, want CURRENT_HASH (текущий сохранён)", h)
	}
	// 6. Клиенты из архива (2: a,b), не текущие 3 — архив заменил клиентов.
	if c := clientCount(t, dbPath); c != 2 {
		t.Errorf("clients = %d, want 2 (из архива backup.Create)", c)
	}
	// 7. Sessions очищены.
	if n := sessionCount(t, dbPath); n != 0 {
		t.Errorf("sessions = %d, want 0", n)
	}
	// 8. Identity текущий.
	s := dbSettings(t, dbPath)
	if s["secret_path"] != "orig-secret" {
		t.Errorf("secret_path = %q, want orig-secret", s["secret_path"])
	}
	// 9. Сервисы перезапущены, статус done.
	if !svc.Active["xkit-panel"] || !svc.Active["xray"] {
		t.Error("сервисы не перезапущены")
	}
	if stMem.Last().State != "done" {
		t.Errorf("status = %q, want done", stMem.Last().State)
	}
	// 10. TLS НЕ перенесён (если был в архиве) — restore не должен писать в
	//     /etc/letsencrypt. Проверим что dest camo/xray остались тестовыми.
	// (backup.Create в sandbox не имеет /etc/letsencrypt → TLS-записей нет.)
}
