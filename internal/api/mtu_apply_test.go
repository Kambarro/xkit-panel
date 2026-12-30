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

func legacyMTUConfig(t *testing.T, tp tunnel.Params) string {
	t.Helper()
	ib, err := tp.NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"inbounds": []any{ib}, "outbounds": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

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
	s := NewServer(st, nil, "test", "vpn.example.com")
	n := s.getNode("node-mtu")
	tp := s.paramsFromCfg(n.Tunnel, n.Host, n.Port, n.TunnelCfg)
	tp.MTU = nodeMTU
	cfg := legacyMTUConfig(t, tp)
	if err := os.WriteFile(nodeCfg, []byte(cfg), 0644); err != nil {
		t.Fatal(err)
	}
	mtuTestWorker(t, nodeCfg)
	return s, st, masterCfg
}

func TestMTULegacyInboundOwnership(t *testing.T) {
	const id = "node-mtu"
	s, st, master := setupMTUApplyTest(t, 1340)
	n := s.getNode(id)
	tp := s.paramsFromCfg(n.Tunnel, n.Host, n.Port, n.TunnelCfg)
	tp.MTU = 1340
	if servers, err := s.nodesAPI().NodeExitDNS(id, n.Host, legacyMTUConfig(t, tp)); err != nil || len(servers) != 0 {
		t.Fatal("отклонён штатный прежний вход с другим MSS", err)
	}
	tp.Path = "/changed-before-apply"
	foreign := legacyMTUConfig(t, tp)
	path := os.Getenv("MTU_NODE_CONFIG")
	if err := os.WriteFile(path, []byte(foreign), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(master)
	if err != nil {
		t.Fatal(err)
	}
	st.SetNodeMTU(id, 1340)
	if err := s.reapplyNodeTunnel(id); err == nil {
		t.Error("принят чужой WS path без секции DNS")
	}
	for file, want := range map[string]string{path: foreign, master: string(before)} {
		if got, e := os.ReadFile(file); e != nil || string(got) != want {
			t.Error("изменён файл", file)
		}
	}
	if st.NodeLastGoodCfg(id) != "" {
		t.Error("опубликован некорректный резерв")
	}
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

func TestMTUTCPOriginalIPv6(t *testing.T) {
	const id = "node-mtu"
	s, st, master := setupMTUApplyTest(t, 1397)
	if _, err := st.DB().Exec(`UPDATE nodes SET host='2001:db8::1', mtu=1397 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	// The old IPv4-sized readback must fail even if the master was written correctly.
	if err := s.reapplyNodeTunnel(id); err == nil || !strings.Contains(err.Error(), "tcpMaxSeg=1357") {
		t.Errorf("unexpected node readback result: %v", err)
	}
	if st.NodeLastGoodCfg(id) != "" {
		t.Fatal("failed readback published a new backup")
	}
	n := s.getNode(id)
	tp := s.paramsFromCfg(n.Tunnel, n.Host, n.Port, n.TunnelCfg)
	tp.MTU = 1397
	if err := os.WriteFile(os.Getenv("MTU_NODE_CONFIG"), []byte(s.buildNodeConfig(tp)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.reapplyNodeTunnel(id); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(master)
	if err != nil {
		t.Fatal(err)
	}
	for section, raw := range map[string][]byte{"inbounds": []byte(st.NodeLastGoodCfg(id)), "outbounds": data} {
		type entry struct {
			Tag            string
			StreamSettings struct{ Sockopt struct{ TCPMaxSeg int } }
		}
		var cfg struct{ Inbounds, Outbounds []entry }
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		mss := 0
		for _, item := range append(cfg.Inbounds, cfg.Outbounds...) {
			if item.Tag == id || item.Tag == "vless-tunnel" {
				mss = item.StreamSettings.Sockopt.TCPMaxSeg
			}
		}
		if mss != 1337 {
			t.Errorf("%s: MSS=%d, want 1337", section, mss)
		}
	}
	if got := s.masterOutboundMTU(id); got != 1397 {
		t.Fatalf("IPv6 master MTU=%d, want 1397", got)
	}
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
	legacy, err := os.ReadFile(os.Getenv("MTU_NODE_CONFIG"))
	if err != nil || strings.Contains(string(legacy), `"dns"`) || string(legacy) != st.NodeLastGoodCfg("node-mtu") {
		t.Fatal("смена MTU добавила DNS в прежний конфиг или потеряла резерв")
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

func TestReplaceMasterOutboundIPv6MTU(t *testing.T) {
	s, st, _ := setupMTUApplyTest(t, 0)
	st.SetNodeMTU("node-mtu", 1397)
	tp := tunnel.Params{Transport: tunnel.WSTLS, Host: "2001:db8::1", Port: 443, UUID: "uuid", SNI: "node.example.com"}
	if err := s.replaceMasterOutbound("node-mtu", tp); err != nil {
		t.Fatal(err)
	}
	if got := s.masterOutboundMTU("node-mtu"); got != 1397 {
		t.Fatalf("master MTU=%d, want 1397", got)
	}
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

func TestTransportInheritsOneMTUSnapshot(t *testing.T) {
	for _, failRestart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restartFailure=%t", failRestart), func(t *testing.T) {
			const id = awgRegressionNode
			st := testStoreAPI(t)
			srv, master := setupAWGTransportFixture(t, st)
			st.SetDefaultNodeMTU(1280)
			if _, err := st.DB().Exec(`UPDATE nodes SET enabled=0,mtu=0 WHERE id=?`, id); err != nil {
				t.Fatal(err)
			}
			before := srv.getNode(id)
			read := func(path string) []byte {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			oldMaster := read(master)
			node := os.Getenv("AWG_TEST_NODE")
			oldNode := legacyMTUConfig(t, srv.paramsFromCfg(before.Tunnel, before.Host, before.Port, before.TunnelCfg))
			if err := os.WriteFile(node, []byte(oldNode), 0600); err != nil {
				t.Fatal(err)
			}
			if failRestart {
				// Отказ только первого запуска. Сохраняем конфиг каждой попытки.
				bin := t.TempDir()
				t.Setenv("TEST_MASTER", master)
				t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
				if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(`#!/bin/sh
set -e
case "$1" in
  restart)
    if [ ! -f "$TEST_MASTER.first" ]; then cp "$TEST_MASTER" "$TEST_MASTER.first"; exit 1; fi
    cp "$TEST_MASTER" "$TEST_MASTER.rollback" ;;
  is-active) echo active ;;
esac
`), 0700); err != nil {
					t.Fatal(err)
				}
			}
			a := srv.nodesAPI()
			deliver := a.DeliverNodeConfig
			changed := false
			a.DeliverNodeConfig = func(nodeID, host, cfg string) error {
				if err := deliver(nodeID, host, cfg); err != nil {
					return err
				}
				if !changed {
					// Детерминированное чередование: нода уже записана, мастер ещё нет.
					if err := verifyConfigMTU(read(node), "inbounds", "vless-tunnel", tunnel.Params{MTU: 1280}); err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					srv.setMTUDefault(rec, httptest.NewRequest("POST", "/api/mtu/default", strings.NewReader(`{"node":1340}`)))
					if rec.Code != 200 {
						t.Fatal(rec.Code, rec.Body.String())
					}
					changed = true
				}
				return nil
			}
			err := a.ApplyTransport(id, tunnel.WSTLS)
			if !changed || st.NodeMTU(id) != 1340 {
				t.Fatalf("изменение общего MTU потеряно: %v", err)
			}
			after := srv.getNode(id)
			if after == nil || after.Enabled {
				t.Fatal("нода не должна включаться")
			}
			if failRestart {
				if err == nil || !strings.Contains(err.Error(), "restart") {
					t.Fatalf("не достигнут сбой рестарта: %v", err)
				}
				if string(read(master)) != string(oldMaster) || string(read(node)) != oldNode || after.Tunnel != before.Tunnel || after.TunnelCfg != before.TunnelCfg {
					t.Fatalf("неполный откат при смене общего MTU: %v", err)
				}
				if err := verifyConfigMTU(read(master+".first"), "outbounds", id, tunnel.Params{MTU: 1280}); err != nil {
					t.Fatal(err)
				}
				if string(read(master+".rollback")) != string(oldMaster) {
					t.Fatal("повторный запуск мастера не получил исходную конфигурацию")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyConfigMTU(read(master), "outbounds", id, tunnel.Params{MTU: 1280}); err != nil {
				t.Fatal(err)
			}
		})
	}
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
		tp.MTU = 1340
		if err := verifyConfigMTU(data, "outbounds", "node-mtu", tp); err != nil {
			t.Fatalf("%s потерял MTU: %v", tr, err)
		}
	}
}

func TestVerifyConfigMTUZeroRequiresAbsentKey(t *testing.T) {
	without := []byte(`{"outbounds":[{"tag":"n","streamSettings":{"network":"ws"}}]}`)
	if err := verifyConfigMTU(without, "outbounds", "n", tunnel.Params{}); err != nil {
		t.Fatalf("отсутствующий sockopt при MTU=0: %v", err)
	}
	withMTU := []byte(`{"outbounds":[{"tag":"n","streamSettings":{"sockopt":{"tcpMaxSeg":1300}}}]}`)
	if err := verifyConfigMTU(withMTU, "outbounds", "n", tunnel.Params{}); err == nil {
		t.Fatal("MTU=0 принят при сохранившемся sockopt.tcpMaxSeg")
	}
	if err := verifyConfigMTU(without, "outbounds", "n", tunnel.Params{MTU: 1340}); err == nil {
		t.Fatal("отсутствующий MTU принят за 1340")
	}
}
