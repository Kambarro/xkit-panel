package bot_test

import (
	"context"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/bot"
	"github.com/kambarro/xkit-panel/internal/clientsapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestQuickWebProvisionAndPublicProfile(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/bot.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ib := store.Inbound{Tag: "ws-tls", Protocol: "vless", Port: 443, Network: "ws", Security: "tls", Enabled: true, InSub: true, Settings: `{}`, Stream: `{"wsSettings":{"path":"/ws"},"tlsSettings":{"serverName":"vpn.example.com"}}`}
	if err := st.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	// Реальный сервис и сборка подписки, без запуска Xray и Telegram.
	var addedEmail, addedUUID string
	api := clientsapi.NewDeps(clientsapi.Deps{Store: st, Domain: func() string { return "vpn.example.com" }, XrayAvailable: func() bool { return true }, UserProto: func(p string) bool { return p == "vless" },
		XrayAddUserProto: func(ctx context.Context, tag, email, uuid, flow, proto string) error {
			if tag != ib.Tag || proto != ib.Protocol {
				t.Fatal("wrong inbound")
			}
			addedEmail, addedUUID = email, uuid
			return nil
		}})
	msg := bot.QuickCreateForTest(t, st, api.ProvisionClientAccess, "Test+user")
	if addedEmail != "Test+user@xkit.local" || !clientsapi.ValidClientEmail(addedEmail) || addedUUID == "" {
		t.Fatal("missing provisioning")
	}
	cl, err := st.GetClient(addedEmail)
	if err != nil || cl == nil || cl.UUID != addedUUID || cl.Country != "any" || !strings.Contains(msg, "https://vpn.example.com/"+st.SubPrefix()+"/"+cl.SubID) {
		t.Fatal("wrong solo subscription", err)
	}
	links := api.SubscriptionLinks(cl.UUID, cl.Email, cl.Name, cl.SubID)
	if len(links) != 1 || !strings.HasPrefix(links[0], "vless://"+addedUUID+"@vpn.example.com:") {
		t.Fatal("public profile does not match provisioned user")
	}
	// Публичный обработчик отдаст 503 при нечитаемой политике.
	if err := st.SetSetting("routing_mode", "invalid"); err != nil {
		t.Fatal(err)
	}
	msg = bot.QuickCreateForTest(t, st, api.ProvisionClientAccess, "next")
	if strings.Contains(msg, "https://") || !strings.Contains(msg, "⚠️") {
		t.Fatal("unreadable policy reported as usable subscription")
	}
}
