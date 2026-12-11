package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
)

func enableTestAWG(t *testing.T, st *store.Store) {
	t.Helper()
	cfg, err := st.GetAWGServer()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enabled = true
	cfg.PrivateKey = "server-private"
	cfg.PublicKey = "server-public"
	cfg.Params = store.AWGParamsJSON(amnezia.AWGParams{
		Jc: 2, Jmin: 8, Jmax: 40, S1: 15, S2: 16,
		S3: 1, S4: 2, H1: "1", H2: "2", H3: "3", H4: "4",
		MTU: 1280, RandomTrailers: true, Version: "3.1",
	})
	if err := st.SaveAWGServer(*cfg); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriptionIncludesExistingAWGPeerCaseInsensitive(t *testing.T) {
	st := testStoreAPI(t)
	enableTestAWG(t, st)
	client := store.Client{
		Email: "kalsi@xkit.local", UUID: "b831381d-6324-4d53-ad4f-8cda48b30811",
		SubID: "0123456789abcdef", Name: "Kalsi", Enabled: true,
	}
	if err := st.UpsertClient(client); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAWGPeer(store.AWGPeer{
		Email: "Kalsi@xkit.local", Name: "Kalsi", PrivateKey: "client-private",
		PublicKey: "client-public", Address: "10.8.1.2/32", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "vpn.example.com")

	links := srv.SubscriptionLinks(client.UUID, client.Email, client.Name, client.SubID)
	var vpnLink string
	for _, link := range links {
		if strings.HasPrefix(link, "vpn://") {
			vpnLink = link
			break
		}
	}
	if vpnLink == "" {
		t.Fatalf("подписка не содержит vpn:// для включённой AmneziaWG: %v", links)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(vpnLink, "vpn://"))
	if err != nil {
		t.Fatal(err)
	}
	conf := string(raw)
	if !strings.Contains(conf, "Endpoint = vpn.example.com:443") ||
		!strings.Contains(conf, "PrivateKey = client-private") {
		t.Fatalf("неожиданный AWG-конфиг:\n%s", conf)
	}
}

func TestWizardProtocolsShowsEnabledAmneziaAsInstalled(t *testing.T) {
	st := testStoreAPI(t)
	enableTestAWG(t, st)
	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	srv.wizardProtocols(rec, httptest.NewRequest(http.MethodGet, "/api/wizard/protocols", nil))

	var response struct {
		Protocols []struct {
			ID        string `json:"id"`
			Available bool   `json:"available"`
			Installed bool   `json:"installed"`
		} `json:"protocols"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, p := range response.Protocols {
		if p.ID == "amnezia" {
			if !p.Available || !p.Installed {
				t.Fatalf("AmneziaWG в мастере: available=%v installed=%v", p.Available, p.Installed)
			}
			return
		}
	}
	t.Fatal("AmneziaWG отсутствует в списке добавления протоколов")
}

func TestApplyProtocolPresetsAcceptsEnabledAmnezia(t *testing.T) {
	st := testStoreAPI(t)
	enableTestAWG(t, st)
	srv := NewServer(st, nil, "test", "vpn.example.com")
	req := httptest.NewRequest(http.MethodPost, "/api/wizard/protocols", nil)

	created, errs := srv.applyProtocolPresets(req, []string{"amnezia"}, "")
	if len(errs) != 0 || len(created) != 1 || created[0] != "amnezia" {
		t.Fatalf("created=%v errs=%v, хотели [amnezia] без ошибок", created, errs)
	}
}
