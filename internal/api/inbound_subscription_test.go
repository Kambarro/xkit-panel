package api

import (
	"net/http"
	"net/http/httptest"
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
