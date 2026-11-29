package api

import (
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDoctorSeesLegacyRealityPresetAfterMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "panel.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := store.Inbound{
		Tag: "preset-reality", Protocol: "vless", Port: 443, Listen: "0.0.0.0",
		Network: "tcp", Security: "reality", Settings: `{"clients":[],"decryption":"none"}`,
		Stream: `{"network":"tcp","security":"reality","realitySettings":{}}`, Enabled: true,
	}
	if err := st.UpsertInbound(legacy); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClient(store.Client{Email: "client@example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetClientProtocols("client@example.com", []string{"preset-reality"})
	if _, err := st.DB().Exec(`INSERT INTO squads(id,name,inbounds) VALUES('default','Default','["preset-reality"]')`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ib, err := st.GetInbound(realityAnchorTag)
	if err != nil || ib == nil {
		t.Fatalf("канонический якорь отсутствует после миграции: ib=%v err=%v", ib, err)
	}
	if !ib.Enabled {
		t.Fatal("якорь должен сохранить enabled")
	}
	if got := st.ClientProtocols("client@example.com"); len(got) != 1 || got[0] != realityAnchorTag {
		t.Fatalf("override клиента не мигрирован: %v", got)
	}
	var squadTags string
	if err := st.DB().QueryRow(`SELECT inbounds FROM squads WHERE id='default'`).Scan(&squadTags); err != nil {
		t.Fatal(err)
	}
	if squadTags != `["vless-reality"]` {
		t.Fatalf("группа не мигрирована: %s", squadTags)
	}

	srv := NewServer(st, nil, "test", "test.local")
	for _, check := range srv.runDoctorChecks() {
		if check.ID == "reality" {
			if check.Status != "ok" {
				t.Fatalf("доктор не видит включённый якорь: %+v", check)
			}
			return
		}
	}
	t.Fatal("доктор не вернул проверку REALITY")
}
