package api

// Регресс-тест провижена ноды: после addMasterOutbound (путь provision.go)
// sockopt.mtu из store.NodeMTU присутствует в config мастера, а inbound ноды
// (собирается тем же tunnel.Params.NodeInbound, что и в provisionNode) — тоже.
// УРОК (баг MTU + out-of-band): provision.go писал master config shell-heredoc'ом
// `cat >` в обход общего билдера — MTU не попадал. Теперь provision идёт через
// replaceMasterOutbound → rewriteMasterOutbound (атомарно) → verifyConfigMTU.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// setupProvisionMTUFixture — мастер-config + нода с MTU, как при провижене.
func setupProvisionMTUFixture(t *testing.T, mtu int) (*Server, *store.Store, string) {
	t.Helper()
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "node-prov", Host: "node.example.com", Port: 443,
		Tunnel: "ws-tls", TunnelCfg: `{"uuid":"uuid","sni":"node.example.com"}`, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetNodeMTU("node-prov", mtu)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		t.Fatal(err)
	}
	// ssh-stub: readback node config c тем же MTU (как будто нода его приняла).
	nodeCfg := filepath.Join(dir, "node-config.json")
	t.Setenv("MTU_NODE_CONFIG", nodeCfg)
	ssh := "#!/bin/sh\n" +
		`case "$*" in` + "\n" +
		`  *"cat /usr/local/etc/xray/config.json"*) cat "$MTU_NODE_CONFIG" ;;` + "\n" +
		`  *"systemctl restart xray"*) echo active ;;` + "\n" +
		`  *) echo OK ;;` + "\n" +
		`esac` + "\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(ssh), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\n[ \"$1\" = is-active ] && echo active\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	// node config fixture: inbound vless-tunnel с sockopt.mtu (как построит tp.NodeInbound).
	ib, err := tunnel.Params{Transport: tunnel.WSTLS, Host: "node.example.com", Port: 443,
		UUID: "uuid", SNI: "node.example.com", TLSCert: "/cert", TLSKey: "/key", MTU: mtu}.NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	ibBytes, _ := json.Marshal(map[string]any{"inbounds": []any{ib}, "outbounds": []any{}})
	if err := os.WriteFile(nodeCfg, ibBytes, 0644); err != nil {
		t.Fatal(err)
	}
	masterCfg := filepath.Join(dir, "master-config.json")
	old := masterConfigPath
	masterConfigPath = masterCfg
	t.Cleanup(func() { masterConfigPath = old })
	if err := os.WriteFile(masterCfg, []byte(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	return NewServer(st, nil, "test", "vpn.example.com"), st, masterCfg
}

// TestProvisionAddMasterOutboundCarriesMTU — путь provision.go (addMasterOutbound)
// кладёт sockopt.mtu из store в master config и пишет ok только после verify.
func TestProvisionAddMasterOutboundCarriesMTU(t *testing.T) {
	srv, st, masterCfg := setupProvisionMTUFixture(t, 1340)
	tp := tunnel.Params{Transport: tunnel.WSTLS, Host: "node.example.com", Port: 443,
		UUID: "uuid", SNI: "node.example.com"}
	srv.addMasterOutbound("node-prov", tp)
	data, err := os.ReadFile(masterCfg)
	if err != nil {
		t.Fatal(err)
	}
	tp.MTU = 1340
	if err := verifyConfigMTU(data, "outbounds", "node-prov", tp); err != nil {
		t.Fatalf("provision: MTU не попал в master config: %v", err)
	}
	// событие node_provision ok — только после успешной записи+verify.
	events, _ := st.RecentEvents(20)
	for _, e := range events {
		if e["kind"] == "node_provision" && e["severity"] == "ok" {
			return
		}
	}
	t.Fatal("нет node_provision ok после addMasterOutbound")
}

// TestProvisionNodeInboundCarriesMTU — конфиг ноды, который строит provisionNode
// (tp.NodeInbound + тот же nodeCfgMap), содержит sockopt.tcpMaxSeg на обоих концах
// для TCP-транспортов. Hysteria2 (UDP) исключён — MTU к нему не применяется (A-01).
func TestProvisionNodeInboundCarriesMTU(t *testing.T) {
	for _, tr := range []tunnel.Transport{tunnel.TCPReality, tunnel.XHTTPReality, tunnel.WSTLS, tunnel.GRPCTLS} {
		tp := tunnel.Params{Transport: tr, Host: "node.example.com", Port: 443, UUID: "uuid",
			PublicKey: "pub", PrivateKey: "priv", ShortID: "sid", SNI: "node.example.com",
			TLSCert: "/cert", TLSKey: "/key", Hy2Pass: "pass", MTU: 1340}
		ib, err := tp.NodeInbound()
		if err != nil {
			t.Fatalf("%s: %v", tr, err)
		}
		if err := verifyConfigMTU(marshalJSONIndentLogged(map[string]any{"inbounds": []any{ib}}),
			"inbounds", "vless-tunnel", tp); err != nil {
			t.Fatalf("%s: node inbound MTU не прошёл verify: %v", tr, err)
		}
	}
}
