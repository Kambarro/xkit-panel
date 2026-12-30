package api

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestXrayDNSMasterOwnership(t *testing.T) {
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), `cat > "$XRAY_DIR/config.json" << XEOF`)
	cfg, _, _ := strings.Cut(rest, "\nXEOF")
	var doc struct {
		Inbounds []struct {
			Stream json.RawMessage `json:"streamSettings"`
		}
	}
	if json.Unmarshal([]byte(cfg), &doc) != nil || len(doc.Inbounds) != 2 {
		t.Fatal("installed config")
	}
	anchor := store.Inbound{Tag: realityAnchorTag, Protocol: "vless", Port: 443, Enabled: true, Stream: string(doc.Inbounds[0].Stream)}
	if !ownedXrayDNS([]byte(cfg), anchor, nil, nil) {
		t.Fatal("not accepting install.sh")
	}
	for _, change := range [][2]string{{`"port":443`, `"port":444`}, {`"clients":[]`, `"clients":[{"email":"removed","id":"stale","flow":"xtls-rprx-vision"}]`}, {`"rules":[`, `"rules":[{"type":"field","port":443,"outboundTag":"direct","ruleTag":"ru-forged"},`}, {`"tag":"blackhole"`, `"tag":"other"`}, {`"dns":`, `"DNS":{},"dns":`}, {`"dns":`, `"dns":{},"dns":`}, {`"direct","protocol":"freedom"`, `"direct","protocol":"blackhole"`}, {`"rules":[`, `"rules":[{"type":"field","port":443,"outboundTag":"direct"},`}, {`$PRIV`, `replaced`}, {`"api":`, `"custom":{},"api":`}} {
		if ownedXrayDNS([]byte(strings.Replace(cfg, change[0], change[1], 1)), anchor, nil, nil) {
			t.Error("accepted", change)
		}
	}
}

func TestXrayDNSRequiresPreviewAndCAS(t *testing.T) {
	var s Server
	calls := 0
	if err := s.applyXrayDNS(context.Background(), "", []string{"1.1.1.1"}, "", func() error { calls++; return nil }); err == nil {
		t.Fatal("no preview")
	}
	if err := s.applyXrayDNS(context.Background(), "", []string{"1.1.1.1"}, "stamp", nil); err == nil || calls != 0 {
		t.Fatal("no CAS", calls)
	}
}
