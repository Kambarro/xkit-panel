package bot

import (
	"context"
	"testing"
)

// Кастомное число дней: валидное значение переводит мастер на шаг трафика.
func TestAddUserCustomDays(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[123] = &addState{Step: "days", Email: "ion"}
	b.mu.Unlock()
	b.addUserDays(ctx, 123, "45")
	b.mu.Lock()
	st := b.states[123]
	b.mu.Unlock()
	if st == nil || st.Step != "gb" || st.Days != 45 {
		t.Fatalf("state=%+v, want Step=gb Days=45", st)
	}
}

// Кастомное число дней: мусор/диапазон не двигают мастер.
func TestAddUserCustomDaysInvalid(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := context.Background()
	for _, val := range []string{"abc", "-1", "9999"} {
		b.mu.Lock()
		b.states[123] = &addState{Step: "days_custom", Email: "ion"}
		b.mu.Unlock()
		b.addUserDays(ctx, 123, val)
		b.mu.Lock()
		st := b.states[123]
		b.mu.Unlock()
		if st == nil || st.Step != "days_custom" {
			t.Fatalf("val=%q: state=%+v, должен остаться days_custom", val, st)
		}
	}
}

// Кастомный лимит устройств: сохраняет hwid и переходит к шагу note.
func TestAddUserCustomHwid(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[321] = &addState{Step: "hwid_custom", Email: "ion", Days: 30, RentTarget: "0"}
	b.mu.Unlock()
	b.addUserHwid(ctx, 321, "5")
	// После выбора устройств — переход к шагу note, hwid сохранён в состоянии.
	b.mu.Lock()
	st := b.states[321]
	b.mu.Unlock()
	if st == nil || st.Step != "note" {
		t.Fatalf("state=%+v, должен быть note", st)
	}
	if st.Hwid != 5 {
		t.Fatalf("Hwid=%d, want 5", st.Hwid)
	}
	// Пропускаем комментарий → клиент создаётся.
	b.addUserNoteSkip(ctx, 321)
	if _, ok := b.states[321]; ok {
		t.Fatal("состояние мастера должно быть очищено")
	}
}

// Кастомный лимит устройств: вне диапазона — мастер не двигается.
func TestAddUserCustomHwidInvalid(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := context.Background()
	b.mu.Lock()
	b.states[321] = &addState{Step: "hwid_custom", Email: "ion", Days: 30}
	b.mu.Unlock()
	b.addUserHwid(ctx, 321, "101")
	if st := b.states[321]; st == nil || st.Step != "hwid_custom" {
		t.Fatalf("state=%+v, должен остаться hwid_custom", st)
	}
}