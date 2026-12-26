package bot

import (
	"context"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestClientAdsBlockButton(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertClient(store.Client{Email: "client@example.com", SubID: "sub", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.DB().Exec(`UPDATE clients SET tg_chat_id=555 WHERE email='client@example.com'`)
	b := New("faketoken", 999, st, "vpn.example.com")
	var synced string
	b.SetRulesSync(func(ctx context.Context, email string, level int) error { synced = email; return nil })
	if !strings.Contains(clientMenuKB(), "cl:ads") || !strings.Contains(clientMenuKB(), "🛡") {
		t.Fatal("ad-block button missing from client menu")
	}
	b.clientAdsBlockSet(context.Background(), 555, 2)
	if got := st.AdsBlock("client@example.com"); got != 2 {
		t.Fatalf("level=%d", got)
	}
	if synced != "client@example.com" {
		t.Fatalf("sync callback=%q", synced)
	}
	b.clientAdsBlockSet(context.Background(), 555, 3)
	if got := st.AdsBlock("client@example.com"); got != 2 {
		t.Fatalf("invalid level changed=%d", got)
	}
}
