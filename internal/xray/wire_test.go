package xray

import (
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"google.golang.org/protobuf/proto"
)

func TestWireNamesAndNestedSettings(t *testing.T) {
	cfg, err := loadInboundConfig(`{"tag":"wire","listen":"127.0.0.1","port":9443,"protocol":"vless","settings":{"decryption":"none","clients":[]},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/wire","mode":"packet-up","downloadSettings":{"address":"127.0.0.1","port":1234,"network":"tcp","tcpSettings":{"acceptProxyProtocol":true}}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	var r proxyman.ReceiverConfig
	if err := proto.Unmarshal(cfg.ReceiverSettings.Value, &r); err != nil {
		t.Fatal(err)
	}
	s := r.StreamSettings
	if s.GetProtocolName() != "splithttp" || len(s.TransportSettings) != 1 || s.TransportSettings[0].ProtocolName != "splithttp" {
		t.Fatal("outer transport not portable")
	}
	var h splithttp.Config
	if err := proto.Unmarshal(s.TransportSettings[0].Settings.Value, &h); err != nil {
		t.Fatal(err)
	}
	d := h.DownloadSettings
	if h.Path != "/wire" || d.GetProtocolName() != "tcp" || len(d.TransportSettings) != 2 || d.TransportSettings[0].ProtocolName != "raw" || d.TransportSettings[1].ProtocolName != "tcp" || d.Port != 1234 {
		t.Fatal("nested transport lost")
	}
	modern, err := d.GetEffectiveTransportSettings()
	if err != nil || !modern.(*raw.Config).AcceptProxyProtocol {
		t.Fatal("new core did not read raw settings")
	}
	m := d.TransportSettings[1].Settings
	var tcp raw.Config
	if m.GetType() != "xray.transport.internet.tcp.Config" || proto.Unmarshal(m.Value, &tcp) != nil || !tcp.AcceptProxyProtocol {
		t.Fatal("typed TCP settings lost")
	}
}

func TestWireNoStreamIsValid(t *testing.T) {
	cfg, err := loadInboundConfig(`{"tag":"wire","listen":"127.0.0.1","port":9443,"protocol":"vless","settings":{"decryption":"none","clients":[]}}`)
	if err != nil {
		t.Fatal(err)
	}
	var r proxyman.ReceiverConfig
	if err := proto.Unmarshal(cfg.ReceiverSettings.Value, &r); err != nil {
		t.Fatal(err)
	}
	if r.StreamSettings != nil {
		t.Fatal("invented stream settings")
	}
}

func TestWireExactOwnership(t *testing.T) {
	const data = `{"tag":"wire","listen":"127.0.0.1","port":9443,"protocol":"vless","settings":{"decryption":"none","clients":[]},"streamSettings":{"network":"tcp","tcpSettings":{"acceptProxyProtocol":true}}}`
	native, err := buildInbound([]byte(data))
	if err != nil || !InboundMatches(native, []byte(data)) {
		t.Fatal("unrecognized native representation", err)
	}
	portable, err := loadInboundConfig(data)
	if err != nil || !InboundMatches(portable, []byte(data)) {
		t.Fatal("unrecognized portable representation", err)
	}
	for _, other := range []string{strings.Replace(data, "9443", "9444", 1), strings.Replace(data, "true", "false", 1)} {
		if InboundMatches(native, []byte(other)) || InboundMatches(portable, []byte(other)) {
			t.Fatal("same tag but different port or transport accepted")
		}
	}
	// An isolated tcp.Config block is not one of the two wizard encodings.
	var receiver proxyman.ReceiverConfig
	if err := proto.Unmarshal(portable.ReceiverSettings.Value, &receiver); err != nil {
		t.Fatal(err)
	}
	receiver.StreamSettings.TransportSettings = receiver.StreamSettings.TransportSettings[1:]
	portable.ReceiverSettings.Value, err = proto.Marshal(&receiver)
	if err != nil || InboundMatches(portable, []byte(data)) {
		t.Fatal("unrecognized encoding must not prove ownership", err)
	}
}

func TestWireManagedAccountOwnership(t *testing.T) {
	settings := func() []byte {
		b, err := json.Marshal(ManagedAWGSOCKSInbound(netip.MustParseAddrPort("127.0.0.1:12345"), rand.Text(), []string{"test@example.invalid"}))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	want := settings()
	got, err := loadInboundConfig(string(want))
	if err != nil || !InboundMatches(got, want) || InboundMatches(got, settings()) {
		t.Fatal("managed account credentials not matched exactly", err)
	}
}
