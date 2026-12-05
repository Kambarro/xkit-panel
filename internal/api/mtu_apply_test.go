package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func setupMTUApplyTest(t *testing.T, nodeMTU int) (*Server, *store.Store, string) {
	t.Helper()
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "node-mtu", Host: "node.example.com", Port: 443,
		Tunnel: "ws-tls", TunnelCfg: `{"uuid":"uuid","sni":"node.example.com"}`, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetNodeMTU("node-mtu", 1280)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		t.Fatal(err)
	}
	nodeCfg := filepath.Join(dir, "node-config.json")
	t.Setenv("MTU_NODE_CONFIG", nodeCfg)
	scripts := map[string]string{
		"ssh": `#!/bin/sh
case "$*" in
  *"cat /usr/local/etc/xray/config.json"*) cat "$MTU_NODE_CONFIG" ;;
  *TLS_CERT_OK*) echo TLS_CERT_OK ;;
  *"systemctl restart xray"*) echo active ;;
  *) echo OK ;;
esac
`,
		"systemctl": "#!/bin/sh\n[ \"$1\" = is-active ] && echo active\nexit 0\n",
		"ufw":       "#!/bin/sh\nexit 0\n",
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	masterCfg := filepath.Join(dir, "master-config.json")
	oldPath := masterConfigPath
	masterConfigPath = masterCfg
	t.Cleanup(func() { masterConfigPath = oldPath })
	if err := os.WriteFile(masterCfg, []byte(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	// A-01: readback-мок node config теперь содержит sockopt.tcpMaxSeg (= MTU-40),
	// как реальный генератор (поле sockopt.mtu ядром не читается).
	var sockoptPart string
	if nodeMTU > 0 {
		sockoptPart = fmt.Sprintf(`,"sockopt":{"tcpMaxSeg":%d}`, nodeMTU-40)
	}
	cfg := fmt.Sprintf(`{"inbounds":[{"tag":"vless-tunnel","streamSettings":{"network":"ws"%s}}],"outbounds":[]}`, sockoptPart)
	if err := os.WriteFile(nodeCfg, []byte(cfg), 0644); err != nil {
		t.Fatal(err)
	}
	return NewServer(st, nil, "test", "vpn.example.com"), st, masterCfg
}

// pollApplyDone — подождать завершения фоновой операции применения ноды
// (в тестах на stub'ах завершается за миллисекунды). Возвращает (failed, err).
func pollApplyDone(t *testing.T, nodeID string) (failed bool, errMsg string) {
	t.Helper()
	for i := 0; i < 800; i++ {
		status, errMsg, _, _ := applyJobStatus(nodeID)
		if status == "applied" {
			return false, ""
		}
		if status == "error" {
			return true, errMsg
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("apply job не завершилась за время теста")
	return false, ""
}

func TestSetNodeMTUVerifiesBothConfigs(t *testing.T) {
	applyJobsMu.Lock()
	delete(applyJobs, "node-mtu")
	applyJobsMu.Unlock()
	srv, st, masterCfg := setupMTUApplyTest(t, 1340)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`))
	srv.setNodeMTU(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("code=%d body=%s, want 202 (async)", rec.Code, rec.Body.String())
	}
	if failed, _ := pollApplyDone(t, "node-mtu"); failed {
		t.Fatal("apply завершилась ошибкой на корректных конфигах")
	}
	data, err := os.ReadFile(masterCfg)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	var outbound map[string]any
	for _, ob := range cfg.Outbounds {
		if ob["tag"] == "node-mtu" {
			outbound = ob
		}
	}
	ss, _ := outbound["streamSettings"].(map[string]any)
	so, _ := ss["sockopt"].(map[string]any)
	if so["tcpMaxSeg"] != float64(1300) {
		t.Fatalf("master streamSettings.sockopt.tcpMaxSeg=%v, want 1300 (MTU 1340-40)", so["tcpMaxSeg"])
	}
	events, err := st.RecentEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event["kind"] == "mtu" && event["severity"] != "ok" {
			t.Fatalf("неуспешное mtu-событие при корректных конфигах: %+v", event)
		}
	}
}

func TestSetNodeMTUErrorOnNodeReadbackMismatch(t *testing.T) {
	applyJobsMu.Lock()
	delete(applyJobs, "node-mtu")
	applyJobsMu.Unlock()
	srv, st, _ := setupMTUApplyTest(t, 1280)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`))
	srv.setNodeMTU(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("code=%d body=%s, want 202 (async)", rec.Code, rec.Body.String())
	}
	failed, _ := pollApplyDone(t, "node-mtu")
	if !failed {
		t.Fatal("apply сообщила успех при несовпадении node inbound MTU — ожидалась ошибка")
	}
	var rawMTU int
	if err := st.DB().QueryRow(`SELECT mtu FROM nodes WHERE id='node-mtu'`).Scan(&rawMTU); err != nil {
		t.Fatal(err)
	}
	if rawMTU != 1280 {
		t.Fatalf("nodes.mtu=%d after failed apply, want rollback to 1280", rawMTU)
	}
	events, err := st.RecentEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event["kind"] == "mtu" {
			if event["severity"] != "error" {
				t.Fatalf("ложное mtu ok: %+v", event)
			}
			return
		}
	}
	t.Fatal("mtu error event not found")
}

func TestReplaceMasterOutboundUsesStoredMTU(t *testing.T) {
	srv, st, masterCfg := setupMTUApplyTest(t, 1340)
	st.SetNodeMTU("node-mtu", 1340)
	srv.replaceMasterOutbound("node-mtu", tunnel.Params{Transport: tunnel.WSTLS,
		Host: "node.example.com", Port: 443, UUID: "uuid", SNI: "node.example.com"})
	data, err := os.ReadFile(masterCfg)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	outbounds, _ := cfg["outbounds"].([]any)
	for _, raw := range outbounds {
		ob, _ := raw.(map[string]any)
		if ob["tag"] != "node-mtu" {
			continue
		}
		ss, _ := ob["streamSettings"].(map[string]any)
		so, _ := ss["sockopt"].(map[string]any)
		if so["tcpMaxSeg"] != float64(1300) {
			t.Fatalf("stored MTU not applied: %#v", ob)
		}
		return
	}
	t.Fatal("node outbound not found")
}

func TestApplyTransportRejectsNodeMTUMismatch(t *testing.T) {
	srv, st, _ := setupMTUApplyTest(t, 1280)
	st.SetNodeMTU("node-mtu", 1340)

	err := srv.applyTransport("node-mtu", tunnel.WSTLS)
	if err == nil {
		t.Fatal("applyTransport сообщил успех, хотя node inbound остался с MTU 1280")
	}
}

func TestSetNodeMTUErrorOnMasterWriteFailure(t *testing.T) {
	applyJobsMu.Lock()
	delete(applyJobs, "node-mtu")
	applyJobsMu.Unlock()
	srv, st, _ := setupMTUApplyTest(t, 1340)
	readOnlyMasterConfig(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`))

	srv.setNodeMTU(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("code=%d body=%s, want 202 (async)", rec.Code, rec.Body.String())
	}
	if failed, _ := pollApplyDone(t, "node-mtu"); !failed {
		t.Fatal("apply завершилась успехом при ошибке записи master config")
	}
	events, err := st.RecentEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event["kind"] == "mtu" && event["severity"] == "ok" {
			t.Fatalf("mtu ok при ошибке записи: %+v", event)
		}
	}
}

func TestReplaceMasterOutboundPreservesMTUAcrossTransports(t *testing.T) {
	srv, st, masterCfg := setupMTUApplyTest(t, 1340)
	st.SetNodeMTU("node-mtu", 1340)
	for _, tr := range []tunnel.Transport{tunnel.WSTLS, tunnel.XHTTPReality} {
		tp := tunnel.Params{Transport: tr, Host: "node.example.com", Port: 443,
			UUID: "uuid", SNI: "node.example.com", PublicKey: "pub", ShortID: "sid"}
		if err := srv.replaceMasterOutbound("node-mtu", tp); err != nil {
			t.Fatalf("%s: %v", tr, err)
		}
		data, err := os.ReadFile(masterCfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyConfigMTU(data, "outbounds", "node-mtu", 1340); err != nil {
			t.Fatalf("%s потерял MTU: %v", tr, err)
		}
	}
}

func TestVerifyConfigMTUZeroRequiresAbsentKey(t *testing.T) {
	without := []byte(`{"outbounds":[{"tag":"n","streamSettings":{"network":"ws"}}]}`)
	if err := verifyConfigMTU(without, "outbounds", "n", 0); err != nil {
		t.Fatalf("отсутствующий sockopt при MTU=0: %v", err)
	}
	withMTU := []byte(`{"outbounds":[{"tag":"n","streamSettings":{"sockopt":{"tcpMaxSeg":1300}}}]}`)
	if err := verifyConfigMTU(withMTU, "outbounds", "n", 0); err == nil {
		t.Fatal("MTU=0 принят при сохранившемся sockopt.tcpMaxSeg")
	}
	if err := verifyConfigMTU(without, "outbounds", "n", 1340); err == nil {
		t.Fatal("отсутствующий MTU принят за 1340")
	}
}
