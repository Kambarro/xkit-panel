package nodesapi

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestExitDNSRepairRefusesDrift(t *testing.T) {
	st := provisionFixture(t, `case "$*" in
 *'echo OK; hostname'*) echo OK;;
 *'cat /usr/local/etc/xray/config.json'*) echo '{"dns":{"servers":["1.1.1.1"]},"inbounds":[{"tag":"vless-tunnel"}]}' ;;
 *) echo changed >> "$TRACE"; exit 1;;esac`)
	n := store.Node{ID: "a", Host: "node.example.org", Tunnel: "ws-tls", TunnelCfg: `{"uuid":"example"}`, Port: 23456, SSHPort: 22}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	p := store.ExitDNSPolicy{Common: []string{"9.9.9.9"}}
	if e := st.SaveExitDNSPolicy(store.ExitDNSPolicy{}, p); e != nil {
		t.Fatal(e)
	}
	if e := st.ActivateExitDNS("a", p, p, nil); e != nil {
		t.Fatal(e)
	}
	if New(st).ProvisionNode(n.ID, "a", "DE", n.Host, n.SSHPort, n.Port, n.Tunnel, "root", "", "custom", 1) {
		t.Fatal("подтверждена чужая нода")
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) {
		t.Fatal("продолжена установка после расхождения DNS")
	}
}
func TestExitDNSForeignLegacySections(t *testing.T) {
	st := provisionFixture(t, "exit 1")
	if err := st.UpsertNode(store.Node{ID: "a", Host: "a.example", Tunnel: "ws-tls", Port: 23456}); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	ib, err := a.paramsFromCfg("ws-tls", "a.example", 23456, "").NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(ib)
	if err != nil {
		t.Fatal(err)
	}
	base := `{"inbounds":[` + string(b) + `]`
	if _, e := a.NodeExitDNS("a", "a.example", base+`}`); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{
		`{"inbounds":[{"tag":"vless-tunnel"}]}`,
		strings.Replace(base, `"streamSettings":{`, `"streamSettings":{"sockopt":{"tcpMaxSeg":1240,"mark":1},`, 1) + `}`,
		base + `,"outbounds":[{"protocol":"socks"}]}`,
		base + `,"routing":{"domainStrategy":"IPIfNonMatch"}}`,
		base + `,"DNS":{}}`,
		base + `,"dns":{},"dns":{}}`,
	} {
		if _, e := a.NodeExitDNS("a", "a.example", raw); e == nil {
			t.Fatal("принята сторонняя конфигурация")
		}
	}
}
