package bot

import (
	"context"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func storeNode(id, country, host string) store.Node {
	return store.Node{ID: id, Name: id, Country: country, Host: host, Enabled: true}
}

// Фикс 1: шаг комментария присутствует в мастере создания.
func TestAddUserFlowHasNoteStep(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[42] = &addState{Step: "hwid_custom", Email: "testuser", Days: 30, RentTarget: "10"}
	b.mu.Unlock()
	b.addUserHwid(ctx, 42, "2")
	b.mu.Lock()
	st := b.states[42]
	b.mu.Unlock()
	if st == nil || st.Step != "note" {
		t.Fatalf("после HWID шаг должен быть note, got %+v", st)
	}
}

// Фикс 1: комментарий сохраняется при создании клиента.
func TestAddUserNoteSaved(t *testing.T) {
	b, st := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[42] = &addState{Step: "note", Email: "noteuser", Days: 30, RentTarget: "0", Hwid: 1}
	b.mu.Unlock()
	b.addUserNote(ctx, 42, "тестовый комментарий")
	var note string
	if err := st.DB().QueryRow(`SELECT note FROM clients WHERE name='noteuser'`).Scan(&note); err != nil {
		t.Fatal(err)
	}
	if note != "тестовый комментарий" {
		t.Fatalf("note=%q, want 'тестовый комментарий'", note)
	}
	if _, ok := b.states[42]; ok {
		t.Fatal("состояние должно быть очищено после создания")
	}
}

// Фикс 1: пропуск комментария = пустой note.
func TestAddUserNoteSkipEmpty(t *testing.T) {
	b, st := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[42] = &addState{Step: "note", Email: "skipuser", Days: 0, RentTarget: "0", Hwid: 0}
	b.mu.Unlock()
	b.addUserNoteSkip(ctx, 42)
	var note string
	if err := st.DB().QueryRow(`SELECT note FROM clients WHERE name='skipuser'`).Scan(&note); err != nil {
		t.Fatal(err)
	}
	if note != "" {
		t.Fatalf("note=%q, want empty", note)
	}
}

// Фикс 1: длинный комментарий отклоняется.
func TestAddUserNoteTooLong(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[42] = &addState{Step: "note", Email: "longuser", Days: 30, RentTarget: "0", Hwid: 1}
	b.mu.Unlock()
	longNote := strings.Repeat("x", 501)
	b.addUserNote(ctx, 42, longNote)
	b.mu.Lock()
	st := b.states[42]
	b.mu.Unlock()
	if st == nil || st.Step != "note" {
		t.Fatal("длинный комментарий должен оставаться на шаге note")
	}
}

// Фикс 2: «Авто (по умолчанию)» убрано из кнопок выбора страны.
func TestCountryOptionsNoAutoButton(t *testing.T) {
	b, st := newTestBot(t, "")
	if err := st.UpsertNode(storeNode("n1", "NL", "nl.test")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	b.askUserCountryOrDays(ctx, 42, "testuser")
	if strings.Contains(b.lastText, "Авто") {
		t.Error("кнопка 'Авто (по умолчанию)' не должна присутствовать")
	}
}

// Фикс 3: кнопка «Подписка» после создания содержит полный email с @xkit.local.
func TestCreateUserSubscriptionButtonHasFullEmail(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[42] = &addState{Step: "note", Email: "ion", Days: 30, RentTarget: "0", Hwid: 1}
	b.mu.Unlock()
	b.addUserNoteSkip(ctx, 42)
	if !strings.Contains(b.lastKB, "sub:ion@xkit.local") {
		t.Fatalf("кнопка подписки должна содержать полный email, got KB: %s", b.lastKB)
	}
}

// Фикс 4: пагинация — 8 клиентов на страницу.
func TestUsersListPagination(t *testing.T) {
	b, _ := newTestBot(t, "")
	for i := 0; i < 10; i++ {
		if err := b.createClient(string(rune('a'+i)), 0, 0, 0, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	b.usersList(ctx, 42)
	if !strings.Contains(b.lastText, "стр. 1/2") {
		t.Fatalf("ожидался заголовок 'стр. 1/2', got: %s", b.lastText)
	}
	if !strings.Contains(b.lastKB, "ul:1") {
		t.Fatal("должна быть кнопка 'Вперёд →' с ul:1")
	}
	b.usersListPage(ctx, 42, 1)
	if !strings.Contains(b.lastText, "стр. 2/2") {
		t.Fatalf("ожидался заголовок 'стр. 2/2', got: %s", b.lastText)
	}
	if !strings.Contains(b.lastKB, "ul:0") {
		t.Fatal("должна быть кнопка '← Назад' с ul:0")
	}
}

// Фикс 4: одна страница — без навигации.
func TestUsersListSinglePageNoNav(t *testing.T) {
	b, _ := newTestBot(t, "")
	if err := b.createClient("single", 0, 0, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	b.usersList(ctx, 42)
	if strings.Contains(b.lastKB, "ul:") {
		t.Fatal("не должно быть кнопок навигации при одной странице")
	}
}
