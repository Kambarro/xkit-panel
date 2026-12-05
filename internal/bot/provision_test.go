package bot

// A-03/A-04 regression: бот вызывает provisionCreate/provisionDelete хуки
// (runtime-доступ), с откатом строки при провале create. Хуки — тот же
// application-service, что и API (см. internal/api/bot_provision_test.go).

import (
	"context"
	"errors"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// storeForTest — открыть временную БД для теста бота.
func storeForTest(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// A-03: createClient вызывает provisionCreate; при провале удаляет строку.
func TestBotCreateClientInvokesProvisionHook(t *testing.T) {
	st := storeForTest(t)
	st.UpsertClient(store.Client{Email: "exist@test.ru", UUID: "u", SubID: "s", Enabled: true})

	called := false
	b := New("", 1, st, "test.local")
	b.SetProvisionCreate(func(ctx context.Context, email string) error {
		called = true
		if email != "new@test.ru" {
			t.Errorf("hook email=%s want new@test.ru", email)
		}
		return nil
	})
	if err := b.CreateClient("new@test.ru", 30, 0); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if !called {
		t.Fatal("provisionCreate хук не вызван (A-03): бот создал только SQLite-строку")
	}
	if cl, _ := st.GetClient("new@test.ru"); cl == nil {
		t.Fatal("строка клиента не сохранена")
	}
}

// A-03 rollback: провал provisionCreate → строка удалена, ошибка возвращена.
func TestBotCreateClientRollbackOnProvisionFailure(t *testing.T) {
	st := storeForTest(t)
	b := New("", 1, st, "test.local")
	b.SetProvisionCreate(func(ctx context.Context, email string) error {
		return errors.New("provision boom")
	})
	if err := b.CreateClient("rb@test.ru", 30, 0); err == nil {
		t.Fatal("CreateClient сообщил успех при провале provisioning'а")
	}
	if cl, _ := st.GetClient("rb@test.ru"); cl != nil {
		t.Fatal("строка клиента осталась после провала provisioning'а (нет отката)")
	}
}

// A-04: doDelete вызывает provisionDelete до DELETE clients.
func TestBotDoDeleteInvokesProvisionHook(t *testing.T) {
	st := storeForTest(t)
	st.UpsertClient(store.Client{Email: "del@test.ru", UUID: "u", SubID: "s", Enabled: true})

	called := false
	b := New("", 1, st, "test.local")
	b.SetProvisionDelete(func(ctx context.Context, email string) error {
		called = true
		if email != "del@test.ru" {
			t.Errorf("hook email=%s want del@test.ru", email)
		}
		// строка ещё должна существовать в момент revoke (revoke до DELETE)
		if cl, _ := st.GetClient(email); cl == nil {
			t.Error("revoke вызвано после DELETE clients — порядок нарушен (A-04)")
		}
		return nil
	})
	b.DoDelete(context.Background(), 1, "del@test.ru")
	if !called {
		t.Fatal("provisionDelete хук не вызван (A-04): бот удалил только SQLite-строку")
	}
	if cl, _ := st.GetClient("del@test.ru"); cl != nil {
		t.Fatal("строка клиента осталась после doDelete")
	}
}

// A-04: doDelete без хука всё равно удаляет строку (legacy-деградация не ломает бот).
func TestBotDoDeleteWithoutHookStillDeletes(t *testing.T) {
	st := storeForTest(t)
	st.UpsertClient(store.Client{Email: "nohook@test.ru", UUID: "u", SubID: "s", Enabled: true})
	b := New("", 1, st, "test.local")
	b.DoDelete(context.Background(), 1, "nohook@test.ru")
	if cl, _ := st.GetClient("nohook@test.ru"); cl != nil {
		t.Fatal("строка клиента осталась без хука")
	}
}
