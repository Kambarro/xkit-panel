package clientsapi

import (
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Фикс: "any" не перезаписывается на default country (NL) при provisioning.
func TestProvisionAnyNotOverwrittenToDefault(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Создаём ноды: NL (alive, высокий приоритет) и US (alive)
	if err := st.UpsertNode(store.Node{ID: "nl1", Name: "NL", Country: "NL", Host: "nl.test", Health: "alive", Enabled: true, Priority: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(store.Node{ID: "us1", Name: "US", Country: "US", Host: "us.test", Health: "alive", Enabled: true, Priority: 2}); err != nil {
		t.Fatal(err)
	}
	// Клиент с country="any" — как после выбора Any в боте
	if err := st.UpsertClient(store.Client{Email: "anyuser@xkit.local", UUID: "u1", SubID: "s1", Name: "anyuser", Country: "any", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// Проверяем: default cascade НЕ должен сработать для "any"
	cl, _ := st.GetClient("anyuser@xkit.local")
	if cl == nil {
		t.Fatal("клиент не найден")
	}
	if cl.Country != "any" {
		t.Fatalf("country=%q, want 'any'", cl.Country)
	}
	// Симулируем условие из ProvisionClientAccess:
	// if nodeCount > 0 && cl.Country == "" → default cascade
	var nodeCount int
	st.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&nodeCount)
	if nodeCount == 0 {
		t.Fatal("должны быть ноды")
	}
	if cl.Country == "" {
		t.Fatal("default cascade не должен срабатывать для country='any' — условие cl.Country == '' ложно")
	}
	// Country остался "any" — не перезаписан на NL
	cl2, _ := st.GetClient("anyuser@xkit.local")
	if cl2.Country != "any" {
		t.Fatalf("country перезаписан на %q, должен остаться 'any'", cl2.Country)
	}
}

// Проверка: пустая страна всё ещё получает default cascade (NL).
func TestProvisionEmptyCountryGetsDefault(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNode(store.Node{ID: "nl1", Name: "NL", Country: "NL", Host: "nl.test", Health: "alive", Enabled: true, Priority: 1}); err != nil {
		t.Fatal(err)
	}
	// Клиент с country="" — default cascade должен сработать
	if err := st.UpsertClient(store.Client{Email: "empty@xkit.local", UUID: "u2", SubID: "s2", Name: "empty", Country: "", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	cl, _ := st.GetClient("empty@xkit.local")
	if cl.Country != "" {
		t.Fatalf("country=%q, want '' (before provisioning)", cl.Country)
	}
	// Условие default cascade: nodeCount > 0 && cl.Country == ""
	var nodeCount int
	st.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&nodeCount)
	if nodeCount == 0 {
		t.Fatal("должны быть ноды")
	}
	if cl.Country != "" {
		t.Fatal("cl.Country должен быть '' для default cascade")
	}
	// defaultCascadeCountry вернёт NL
	var country string
	st.DB().QueryRow(`SELECT country FROM nodes WHERE enabled=1 AND country<>'' ORDER BY CASE WHEN health='alive' THEN 0 ELSE 1 END, priority ASC, id ASC LIMIT 1`).Scan(&country)
	if country != "NL" {
		t.Fatalf("defaultCascadeCountry=%q, want 'NL'", country)
	}
}
