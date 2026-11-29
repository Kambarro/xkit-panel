package api

import (
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

func TestMigratedPresetSubscriptionIncludesThreeLinks(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "panel.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClient(store.Client{
		Email: "client@example.com", UUID: "b831381d-6324-4d53-ad4f-8cda48b30811",
		SubID: "0123456789abcdef", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	presets := []store.Inbound{
		{Tag: realityAnchorTag, Protocol: "vless", Port: 443, Network: "tcp", Security: "reality",
			Settings: `{"realityPub":"pub","realitySid":"sid","realitySni":"vpn.example.com"}`, Stream: `{"network":"tcp","security":"reality"}`},
		{Tag: "preset-xhttp", Protocol: "vless", Port: 8444, Network: "xhttp", Security: "reality",
			Settings: `{"realityPub":"pub","realitySid":"sid","realitySni":"vpn.example.com"}`, Stream: `{"network":"xhttp","security":"reality","xhttpSettings":{"path":"/xh","mode":"auto"}}`},
		{Tag: "preset-ws-tls", Protocol: "vless", Port: 8445, Network: "ws", Security: "tls",
			Settings: `{}`, Stream: `{"network":"ws","security":"tls","wsSettings":{"path":"/ws"},"tlsSettings":{"serverName":"vpn.example.com"}}`},
		{Tag: dispatcherTag, Protocol: "vless", Port: 9443, Network: "tcp", Security: "tls", Settings: `{}`, Stream: `{"network":"tcp","security":"tls"}`},
	}
	for _, ib := range presets {
		ib.Enabled = true
		ib.InSub = false // состояние старой БД со стенда
		if err := st.UpsertInbound(ib); err != nil {
			t.Fatal(err)
		}
	}
	// Первый Open на новом коде уже поставил маркер; убираем его, чтобы
	// повторный Open воспроизвёл обновление старой БД, а не создание новой.
	if _, err := st.DB().Exec(`DELETE FROM settings WHERE key='migration_039_preset_in_sub'`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	rows, err := st.DB().Query(`SELECT tag,protocol,port,network,security,settings,stream FROM inbounds WHERE enabled=1 AND in_sub=1 AND tag NOT IN ('api-in','api','tls-dispatcher')`)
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
	eff, source := st.EffectiveProtocols("client@example.com")
	if source != "all" {
		t.Fatalf("клиент должен наследовать все протоколы, source=%s", source)
	}
	allowed := map[string]bool{}
	for _, tag := range eff {
		allowed[tag] = true
	}
	var filtered []subscription.InboundSpec
	for _, sp := range specs {
		if allowed[sp.Tag] {
			filtered = append(filtered, sp)
		}
	}
	links := subscription.LinksFromInbounds(filtered, "b831381d-6324-4d53-ad4f-8cda48b30811", "client@example.com", "", "vpn.example.com")
	if len(links) != 3 {
		t.Fatalf("подписка содержит %d ссылок вместо 3: %v", len(links), links)
	}
	if dispatcher, _ := st.GetInbound(dispatcherTag); dispatcher == nil || dispatcher.InSub {
		t.Fatal("миграция не должна включать tls-dispatcher в подписку")
	}

	// Миграция одноразовая: позднее ручное скрытие якоря переживает рестарт.
	if err := st.SetInboundInSub(realityAnchorTag, false); err != nil {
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
	if ib, _ := st.GetInbound(realityAnchorTag); ib == nil || ib.InSub {
		t.Fatal("повторный запуск миграции отменил ручное скрытие REALITY")
	}
}
