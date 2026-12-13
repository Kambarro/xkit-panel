package bot

import (
	"context"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Единый источник правды: бот пишет срок аренды в nodes.expiry (та же строка,
// что читает/пишет веб-панель). Продление — от max(now, текущий expiry).
func TestNodeExpirySetSingleSource(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "Example-A", Country: "DE", Host: "h", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	b := New("faketoken", 999, st, "vpn.example.com")

	before := time.Now().Unix()
	b.nodeExpirySet(context.Background(), 999, "n1", "30")
	var exp int64
	st.DB().QueryRow(`SELECT expiry FROM nodes WHERE id='n1'`).Scan(&exp)
	if exp < before+29*86400 || exp > before+31*86400 {
		t.Fatalf("expiry=%d вне окна (want ~+30 дней)", exp)
	}

	// продление от будущего срока, не от now
	future := time.Now().AddDate(0, 0, 100).Unix()
	st.DB().Exec(`UPDATE nodes SET expiry=? WHERE id='n1'`, future)
	b.nodeExpirySet(context.Background(), 999, "n1", "10")
	st.DB().QueryRow(`SELECT expiry FROM nodes WHERE id='n1'`).Scan(&exp)
	if exp < future+9*86400 || exp > future+11*86400 {
		t.Fatalf("продление от будущего: got %d, want ~%d", exp, future+10*86400)
	}

	// бессрочно
	b.nodeExpirySet(context.Background(), 999, "n1", "0")
	st.DB().QueryRow(`SELECT expiry FROM nodes WHERE id='n1'`).Scan(&exp)
	if exp != 0 {
		t.Fatalf("expiry=%d, want 0", exp)
	}
}

// Callback-форматы сроков аренды.
func TestNodeExpiryCallbacks(t *testing.T) {
	p, r := splitCallback("nx:n1")
	if p != "nx" || r != "n1" {
		t.Fatalf("nx split = (%q,%q)", p, r)
	}
	_, rest := splitCallback("ne:n1:365")
	nid, d := splitCallback(rest)
	if nid != "n1" || d != "365" {
		t.Fatalf("ne split = (%q,%q)", nid, d)
	}
}
// Аренда мастера: settings master_expiry — единый источник.
func TestMasterExpirySetSingleSource(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b := New("faketoken", 999, st, "vpn.example.com")
	before := time.Now().Unix()
	b.masterExpirySet(context.Background(), 999, "30")
	exp := masterExpiry(st.GetSetting("master_expiry", ""))
	if exp < before+29*86400 || exp > before+31*86400 {
		t.Fatalf("master expiry=%d вне окна +30 дней", exp)
	}
	b.masterExpirySet(context.Background(), 999, "0")
	if got := masterExpiry(st.GetSetting("master_expiry", "")); got != 0 {
		t.Fatalf("master expiry=%d, want 0", got)
	}
}

// Ввод числа дней текстом: нода и мастер, отклонение мусора.
func TestApplyRentDays(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "N1", Country: "DE", Host: "h", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	b := New("faketoken", 999, st, "vpn.example.com")
	ctx := context.Background()
	before := time.Now().Unix()

	// нода: ввод 14
	b.beginRentInput(ctx, 999, "node:n1")
	b.applyRentDays(ctx, 999, "14")
	var exp int64
	st.DB().QueryRow(`SELECT expiry FROM nodes WHERE id='n1'`).Scan(&exp)
	if exp < before+13*86400 || exp > before+15*86400 {
		t.Fatalf("node expiry=%d вне окна +14", exp)
	}

	// мусор: состояние сохраняется, значение не меняется
	b.beginRentInput(ctx, 999, "node:n1")
	b.applyRentDays(ctx, 999, "abc")
	var exp2 int64
	st.DB().QueryRow(`SELECT expiry FROM nodes WHERE id='n1'`).Scan(&exp2)
	if exp2 != exp {
		t.Fatalf("мусорный ввод изменил expiry: %d != %d", exp2, exp)
	}

	// мастер: ввод 5
	b.beginRentInput(ctx, 999, "master")
	b.applyRentDays(ctx, 999, "5")
	mexp := masterExpiry(st.GetSetting("master_expiry", ""))
	if mexp < before+4*86400 || mexp > before+6*86400 {
		t.Fatalf("master expiry=%d вне окна +5", mexp)
	}
}
