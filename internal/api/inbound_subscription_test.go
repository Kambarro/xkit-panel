package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

func TestCreatedInboundsDefaultSubscriptionIncludesAll(t *testing.T) {
	s := testStoreAPI(t)
	srv := NewServer(s, nil, "test", "vpn.example.com")
	if err := s.UpsertClient(store.Client{
		Email: "client@example.com", UUID: "b831381d-6324-4d53-ad4f-8cda48b30811",
		SubID: "0123456789abcdef", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	bodies := []string{
		`{"tag":"vless-grpc","protocol":"vless","port":18081,"network":"grpc","security":"none"}`,
		`{"tag":"vmess-grpc","protocol":"vmess","port":18082,"network":"grpc","security":"none"}`,
		`{"tag":"trojan-tcp","protocol":"trojan","port":18083,"network":"tcp","security":"none"}`,
	}
	for _, body := range bodies {
		req := httptest.NewRequest(http.MethodPost, "/api/inbounds", strings.NewReader(body))
		rec := httptest.NewRecorder()
		srv.createInbound(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("createInbound: code=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	eff, source := s.EffectiveProtocols("client@example.com")
	if source != "all" || len(eff) != 3 {
		t.Fatalf("effective=%v source=%s, want all 3", eff, source)
	}
	rows, err := s.DB().Query(`SELECT tag,protocol,port,network,security,settings,stream FROM inbounds WHERE enabled=1 AND in_sub=1 AND tag NOT IN ('api-in','api','tls-dispatcher')`)
	if err != nil {
		t.Fatal(err)
	}
	var specs []subscription.InboundSpec
	for rows.Next() {
		var tag, protocol, network, security, settings, stream string
		var port int
		if err := rows.Scan(&tag, &protocol, &port, &network, &security, &settings, &stream); err != nil {
			t.Fatal(err)
		}
		specs = append(specs, subscription.ParseInboundSpec(tag, protocol, port, network, security, settings, stream))
	}
	rows.Close()
	links := subscription.LinksFromInbounds(specs, "b831381d-6324-4d53-ad4f-8cda48b30811", "client@example.com", "", "vpn.example.com")
	if len(links) != 3 {
		t.Fatalf("subscription links=%d specs=%d, want 3", len(links), len(specs))
	}
}

func TestClientSubscriptionMatchesPublicTransports(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "vpn.example.com")
	client := store.Client{
		Email: "client@example.com", UUID: "b831381d-6324-4d53-ad4f-8cda48b30811",
		SubID: "0123456789abcdef", Enabled: true,
	}
	if err := st.UpsertClient(client); err != nil {
		t.Fatal(err)
	}
	inbounds := []store.Inbound{
		{Tag: "tcp-reality", Protocol: "vless", Port: 443, Network: "tcp", Security: "reality", Enabled: true, InSub: true, Settings: `{"realityPub":"pub","realitySid":"sid","realitySni":"vpn.example.com"}`},
		{Tag: "xhttp-reality", Protocol: "vless", Port: 8443, Network: "xhttp", Security: "reality", Enabled: true, InSub: true, Settings: `{"realityPub":"pub","realitySid":"sid","realitySni":"vpn.example.com"}`, Stream: `{"xhttpSettings":{"path":"/xhttp"}}`},
		{Tag: "ws-tls", Protocol: "vless", Port: 443, Network: "ws", Security: "tls", Enabled: true, InSub: true, Stream: `{"wsSettings":{"path":"/ws"},"tlsSettings":{"serverName":"vpn.example.com"}}`},
	}
	for _, ib := range inbounds {
		if err := st.UpsertInbound(ib); err != nil {
			t.Fatal(err)
		}
	}

	rec := httptest.NewRecorder()
	srv.clientSubscription(rec, httptest.NewRequest(http.MethodGet, "/api/subscription?email="+client.Email, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Links              []string `json:"links"`
		SubscriptionBase64 string   `json:"subscription_base64"`
		SubscriptionURL    string   `json:"subscription_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Links) != 3 {
		t.Fatalf("admin links=%d (%v), want 3", len(response.Links), response.Links)
	}
	gotTypes := map[string]bool{}
	for _, link := range response.Links {
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		gotTypes[u.Query().Get("type")] = true
	}
	for _, want := range []string{"tcp", "xhttp", "ws"} {
		if !gotTypes[want] {
			t.Errorf("admin transports=%v, missing %q", gotTypes, want)
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(response.SubscriptionBase64)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(string(decoded), "\n"); !reflect.DeepEqual(got, response.Links) {
		t.Errorf("subscription_base64=%v, links=%v", got, response.Links)
	}
	wantURL := "https://vpn.example.com/" + st.SubPrefix() + "/0123456789abcdef"
	if response.SubscriptionURL != wantURL {
		t.Errorf("subscription_url=%q, want %q", response.SubscriptionURL, wantURL)
	}
}
