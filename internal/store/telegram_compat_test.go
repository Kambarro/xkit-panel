package store_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

// Verify the DB with the previous release, not with the candidate's own checker.
func TestTelegramMainCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	// Use the panel's fresh-install path: store.Open alone omits the required MAIN checkpoint.
	st, err := panelupdate.OpenPanelStore(path, "2.1.1")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, id := range []string{"first", "second"} {
		if err = st.UpsertClient(store.Client{Email: id, SubID: id, UUID: id, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	token := strings.Repeat("a", 32)
	if err = st.IssueTelegramClaim("first", token); err != nil {
		t.Fatal(err)
	}
	if err = st.IssueTelegramClaim("second", token); err == nil {
		t.Fatal("ambiguous invitation")
	}
	if bin := os.Getenv("XKIT_TEST_PREVIOUS_MAIN"); bin != "" {
		if out, err := exec.Command(bin, "--check-db", path).CombinedOutput(); err != nil {
			t.Fatalf("previous MAIN: %v: %s", err, out)
		}
	}
	var count int
	if err = st.DB().QueryRow(`SELECT count(*) FROM pragma_table_info('clients') WHERE name='tg_claim_until'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("MAIN 2.0.0 rejects a new column", err)
	}
	// The old bot compares trimmed /start payloads directly with this column.
	var record string
	if err = st.DB().QueryRow(`SELECT tg_claim_token FROM clients WHERE email='first'`).Scan(&record); err != nil || record == strings.TrimSpace(record) || strings.Contains(record, token) {
		t.Fatal("legacy bot could accept a stored record", err)
	}
	if _, err = st.DB().Exec(`UPDATE clients SET updated_at=0`); err != nil {
		t.Fatal(err)
	}
	if email, _, err := st.RedeemTelegramClaim(42, token); err != nil || email != "first" {
		t.Fatal("expiry must not use client edit time", err)
	}
}
