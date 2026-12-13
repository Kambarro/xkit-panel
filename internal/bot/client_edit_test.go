package bot

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Срок в боте: «сколько дней осталось» → сегодня + N (как в панели).
func TestApplyClientExpiryDaysLeft(t *testing.T) {
	b, st := newTestBot(t, "a@xkit.local")
	ctx := context.Background()
	b.setEditState(77, "client_expiry", "a@xkit.local")
	b.applyClientExpiry(ctx, 77, "a@xkit.local", "45")
	var exp int64
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='a@xkit.local'`).Scan(&exp)
	want := time.Now().AddDate(0, 0, 45).Unix()
	if d := exp - want; d > 86400 || d < -86400 {
		t.Fatalf("expiry=%d, want ~%d", exp, want)
	}
	if _, ok := b.states[77]; ok {
		t.Fatal("состояние должно быть очищено")
	}
}

// Невалидный ввод не меняет срок и не сбрасывает шаг.
func TestApplyClientExpiryInvalid(t *testing.T) {
	b, st := newTestBot(t, "a@xkit.local")
	ctx := context.Background()
	st.DB().Exec(`UPDATE clients SET expiry=111 WHERE email='a@xkit.local'`)
	b.setEditState(77, "client_expiry", "a@xkit.local")
	b.applyClientExpiry(ctx, 77, "a@xkit.local", "abc")
	var exp int64
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='a@xkit.local'`).Scan(&exp)
	if exp != 111 {
		t.Fatalf("expiry=%d, want 111 (не должен меняться)", exp)
	}
	if stState := b.states[77]; stState == nil || stState.Step != "client_expiry" {
		t.Fatalf("state=%+v, должен остаться client_expiry", stState)
	}
}

// Квота и устройства — числом.
func TestApplyClientQuotaAndHWID(t *testing.T) {
	b, st := newTestBot(t, "a@xkit.local")
	ctx := context.Background()
	b.setEditState(77, "client_quota", "a@xkit.local")
	b.applyClientQuota(ctx, 77, "a@xkit.local", "300")
	var qb int64
	st.DB().QueryRow(`SELECT quota_bytes FROM clients WHERE email='a@xkit.local'`).Scan(&qb)
	if qb != 300*1024*1024*1024 {
		t.Fatalf("quota=%d, want 300GiB", qb)
	}
	b.setEditState(77, "client_hwid", "a@xkit.local")
	b.applyClientHWID(ctx, 77, "a@xkit.local", "7")
	if lim := st.ClientHWIDLimit("a@xkit.local"); lim != 7 {
		t.Fatalf("hwid_limit=%d, want 7", lim)
	}
}

// Комментарий: текст и «-» для очистки.
func TestApplyClientNote(t *testing.T) {
	b, st := newTestBot(t, "a@xkit.local")
	ctx := context.Background()
	b.setEditState(77, "client_note", "a@xkit.local")
	b.applyClientNote(ctx, 77, "a@xkit.local", "  платит до марта  ")
	var note string
	st.DB().QueryRow(`SELECT note FROM clients WHERE email='a@xkit.local'`).Scan(&note)
	if note != "платит до марта" {
		t.Fatalf("note=%q", note)
	}
	b.setEditState(77, "client_note", "a@xkit.local")
	b.applyClientNote(ctx, 77, "a@xkit.local", "-")
	st.DB().QueryRow(`SELECT note FROM clients WHERE email='a@xkit.local'`).Scan(&note)
	if note != "" {
		t.Fatalf("note=%q, want empty", note)
	}
}
// Мастер создания: при наличии нод появляется шаг страны, выбор ведёт к сроку.
func TestAddUserCountryStep(t *testing.T) {
	b, st := newTestBot(t, "")
	ctx := context.Background()
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "nl-1", Country: "NL", Host: "nl.example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	b.askUserCountryOrDays(ctx, 55, "newuser")
	b.mu.Lock()
	st1 := b.states[55]
	b.mu.Unlock()
	if st1 == nil || st1.Step != "country" {
		t.Fatalf("state=%+v, want Step=country", st1)
	}
	b.addUserCountryPicked(ctx, 55, "NL")
	b.mu.Lock()
	st2 := b.states[55]
	b.mu.Unlock()
	if st2 == nil || st2.Step != "days" || st2.Country != "NL" {
		t.Fatalf("state=%+v, want Step=days Country=NL", st2)
	}
}

// Создание клиента сохраняет выбранную страну.
func TestCreateClientWithCountry(t *testing.T) {
	b, st := newTestBot(t, "")
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "nl-1", Country: "NL", Host: "nl.example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := b.createClient("countryuser", 30, 0, 0, "NL", ""); err != nil {
		t.Fatal(err)
	}
	var country string
	var code uint32
	st.DB().QueryRow(`SELECT country, country_code FROM clients WHERE name='countryuser'`).Scan(&country, &code)
	if country != "NL" || code == 0 {
		t.Fatalf("country=%q code=%d, want NL + code", country, code)
	}
}

// Технический email (@xkit.local) не должен попадать в отображаемое имя.
func TestClientDisplayNameHidesTechnicalEmail(t *testing.T) {
	cases := []store.Client{
		{Email: "ivan@xkit.local", Name: "Иван"},
		{Email: "ivan@xkit.local", Name: "ivan@xkit.local"},
		{Email: "ivan@xkit.local", Name: ""},
	}
	for _, c := range cases {
		if got := clientDisplayName(c); got != "Иван" && got != "ivan" {
			t.Errorf("display=%q for %+v", got, c)
		}
		if strings.Contains(clientDisplayName(c), "@xkit.local") {
			t.Errorf("technical email leaked: %q", clientDisplayName(c))
		}
	}
}
