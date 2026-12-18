package firewallapi

// Тесты контракта портов: hidden-inbound не открывает порт наружу, hysteria2 —
// udp, служебные теги пропускаются, MTProto-порт учитывается из настроек.

import (
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func newAPI(t *testing.T) (*API, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "fw.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return New(Deps{Store: st, DispatcherTag: "tls-dispatcher"}), st
}

func TestSharedInboundPort(t *testing.T) {
	a, st := newAPI(t)
	for _, proto := range []string{"vless", "hysteria2"} {
		if err := st.UpsertInbound(store.Inbound{Tag: proto, Port: 9111, Protocol: proto, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	if got := a.NeededPorts()[9111]; got != "tcp,udp" {
		t.Fatal(got)
	}
}

func TestNeededPortsFromInbounds(t *testing.T) {
	a, st := newAPI(t)
	ibs := []store.Inbound{
		{Tag: "vless-tcp", Port: 8443, Protocol: "vless", Enabled: true},
		{Tag: "hy2", Port: 8444, Protocol: "hysteria2", Enabled: true},
		{Tag: "off", Port: 8445, Protocol: "vless", Enabled: false},
		{Tag: "hidden", Port: 8446, Protocol: "vless", Enabled: true, Hidden: true},
		{Tag: "tls-dispatcher", Port: 8447, Protocol: "vless", Enabled: true},
		{Tag: "api-in", Port: 8448, Protocol: "vless", Enabled: true},
	}
	for _, ib := range ibs {
		if err := st.UpsertInbound(ib); err != nil {
			t.Fatalf("UpsertInbound(%s): %v", ib.Tag, err)
		}
	}
	got := a.NeededPorts()
	if p, ok := got[8443]; !ok || p != "tcp" {
		t.Errorf("8443=%q,%v want tcp", p, ok)
	}
	if p, ok := got[8444]; !ok || p != "udp" {
		t.Errorf("hysteria2 должен открывать udp: %q,%v", p, ok)
	}
	for _, port := range []int{8445, 8446, 8447, 8448} {
		if _, ok := got[port]; ok {
			t.Errorf("порт %d не должен открываться (off/hidden/служебный)", port)
		}
	}
}

func TestNeededPortsNoMTProtoLegacy(t *testing.T) {
	a, st := newAPI(t)
	if err := st.SetSetting("tg_mtproto_enabled", "1"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("tg_mtproto_port", "9000"); err != nil {
		t.Fatal(err)
	}
	ports := a.NeededPorts()
	// MTProto убран — порт не открывается (Web Proxy за nginx 443)
	if _, ok := ports[9000]; ok {
		t.Error("MTProto legacy порт 9000 не должен открываться (Web Proxy за nginx 443)")
	}
	if _, ok := ports[8449]; ok {
		t.Error("MTProto legacy порт 8449 не должен открываться")
	}
}
