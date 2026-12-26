package api

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

const (
	mtuOutbound   = `{"outbounds":[{"tag":"node-mtu","protocol":"vless","settings":{"address":"node.example.com","port":443,"id":"uuid","encryption":"none","flow":""},"streamSettings":{"network":"ws","security":"tls"`
	mtuWithoutMSS = mtuOutbound + `}}]}`
	mtuWithMSS    = mtuOutbound + `,"sockopt":{"tcpMaxSeg":1300}}}]}`
)

// TestMasterOutboundMTU — помощник авто-синхронизации читает sockopt.mtu outbound-а
// ноды из config.json мастера (0 если отсутствует/нет outbound). Задача 1.2.4 #2.
func TestMasterOutboundMTU(t *testing.T) {
	srv, _, masterCfg := setupMTUApplyTest(t, 1340)
	// конфиг мастера с outbound node-mtu без mtu (симуляция node-nl-7039: mtu=None)
	if err := os.WriteFile(masterCfg, []byte(mtuWithoutMSS), 0644); err != nil {
		t.Fatal(err)
	}
	if got := srv.masterOutboundMTU("node-mtu"); got != 0 {
		t.Fatalf("masterOutboundMTU без sockopt.mtu = %d, want 0", got)
	}
	// конфиг с tcpMaxSeg (A-01: ядро применяет MTU через tcpMaxSeg = MTU-40)
	if err := os.WriteFile(masterCfg, []byte(mtuWithMSS), 0644); err != nil {
		t.Fatal(err)
	}
	if got := srv.masterOutboundMTU("node-mtu"); got != 1340 {
		t.Fatalf("masterOutboundMTU = %d, want 1340 (tcpMaxSeg 1300 + 40)", got)
	}
	for _, settings := range []string{legacyPathSettings, flatPathSettings} {
		settings = strings.Replace(settings, "mgmt.example", "2001:db8::1", 1)
		raw := `{"outbounds":[{"tag":"node-mtu","protocol":"vless","settings":` + settings + `,"streamSettings":{"network":"ws","security":"tls","sockopt":{"tcpMaxSeg":1300}}}]}`
		if err := os.WriteFile(masterCfg, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if got := srv.masterOutboundMTU("node-mtu"); got != 1360 {
			t.Errorf("IPv6 MTU = %d, want 1360 for %s", got, settings)
		}
	}
	// outbound отсутствует → 0
	if got := srv.masterOutboundMTU("node-missing"); got != 0 {
		t.Fatalf("masterOutboundMTU отсутствующего outbound = %d, want 0", got)
	}
}

// TestSyncNodeMTUsAppliesMissingMTU — при старте панели нода с mtu>0 в БД и без mtu
// в config мастера → переприменяется (reapplyNodeTunnel на stub'ах), событие info+ok.
// Не циклится: одна попытка на ноду. Задача 1.2.4 #2.
func TestSyncNodeMTUsAppliesMissingMTU(t *testing.T) {
	srv, st, masterCfg := setupMTUApplyTest(t, 1340)
	st.SetNodeMTU("node-mtu", 1340)
	// мастер-конфиг без mtu у outbound ноды (как у node-nl-7039)
	if err := os.WriteFile(masterCfg, []byte(mtuWithoutMSS), 0644); err != nil {
		t.Fatal(err)
	}
	// node inbound config уже имеет mtu=1340 (setupMTUApplyTest), reapply применит и
	// verifyConfigMTU пройдёт → событие ok.
	srv.SyncNodeMTUs()

	events, err := st.RecentEvents(30)
	if err != nil {
		t.Fatal(err)
	}
	foundInfo, foundOk := false, false
	for _, e := range events {
		if e["kind"] != "mtu" {
			continue
		}
		if e["severity"] == "info" {
			foundInfo = true
		}
		if e["severity"] == "ok" {
			foundOk = true
		}
	}
	if !foundInfo {
		t.Error("нет mtu info-события досинхронизации")
	}
	if !foundOk {
		t.Error("нет mtu ok-события после досинхронизации")
	}
}

// TestSyncNodeMTUsSkipsAlreadySynced — если в конфиге mtu уже равен БД → не трогаем.
func TestSyncNodeMTUsSkipsAlreadySynced(t *testing.T) {
	srv, st, masterCfg := setupMTUApplyTest(t, 1340)
	st.SetNodeMTU("node-mtu", 1340)
	// конфиг уже синхронен (tcpMaxSeg=1300 → MTU 1340)
	if err := os.WriteFile(masterCfg, []byte(mtuWithMSS), 0644); err != nil {
		t.Fatal(err)
	}
	srv.SyncNodeMTUs()
	events, _ := st.RecentEvents(30)
	for _, e := range events {
		if e["kind"] == "mtu" && e["severity"] == "info" {
			t.Fatal("досинхронизация запущена для уже синхронной ноды")
		}
	}
}

// TestSyncNodeMTUsSkipsAWGAndNoMTU — AWG-каскад и ноды без своего MTU не трогаются.
func TestSyncNodeMTUsSkipsAWGAndNoMTU(t *testing.T) {
	srv, st, _ := setupMTUApplyTest(t, 1340)
	// основная нода из setup'а тоже без своего MTU (сбросим), чтобы её не трогало
	st.SetNodeMTU("node-mtu", 0)
	// AWG-нода
	if err := st.UpsertNode(store.Node{ID: "node-awg", Host: "awg.example.com", Tunnel: "awg", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// нода без MTU (mtu=0 в БД) с xray-туннелем
	if err := st.UpsertNode(store.Node{ID: "node-nomtu", Host: "n.example.com", Tunnel: "ws-tls", TunnelCfg: `{}`, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	srv.SyncNodeMTUs()
	events, _ := st.RecentEvents(30)
	for _, e := range events {
		if e["kind"] == "mtu" && e["severity"] == "info" {
			t.Fatalf("AWG/no-MTU нода не должна была тронуться: %+v", e)
		}
	}
}

// TestSyncNodeMTUsErrorEventOnApplyFailure — провал apply → событие error, без зацикливания.
func TestSyncNodeMTUsErrorEventOnApplyFailure(t *testing.T) {
	srv, st, masterCfg := setupMTUApplyTest(t, 1340)
	st.SetNodeMTU("node-mtu", 1340)
	// мастер-конфиг без mtu + сделаем node inbound config несовместимым (mtu=1280),
	// чтобы verifyConfigMTU провалился → reapplyNodeTunnel вернёт ошибку.
	nodeCfg := filepath.Join(os.Getenv("MTU_NODE_CONFIG"))
	if err := os.WriteFile(nodeCfg, []byte(`{"inbounds":[{"tag":"vless-tunnel","streamSettings":{"network":"ws","sockopt":{"tcpMaxSeg":1240}}}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(masterCfg, []byte(mtuWithoutMSS), 0644); err != nil {
		t.Fatal(err)
	}
	srv.SyncNodeMTUs()
	events, _ := st.RecentEvents(30)
	foundErr := false
	for _, e := range events {
		if e["kind"] == "mtu" && e["severity"] == "error" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatal("провал досинхронизации не дал mtu error-события")
	}
}

func TestAWGFlatSOCKS(t *testing.T) {
	srv, _, path := setupMTUApplyTest(t, 1340)
	if err := srv.setMasterOutboundSOCKS("node-mtu", 1080); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	var cfg struct{ Outbounds []map[string]any }
	if err != nil || json.Unmarshal(raw, &cfg) != nil || len(cfg.Outbounds) != 2 {
		t.Fatal("cannot read AWG outbound", err)
	}
	ob := cfg.Outbounds[1]
	ep, _ := ob["settings"].(map[string]any)
	if ob["tag"] != "node-mtu" || ob["protocol"] != "socks" || len(ep) != 2 || ep["address"] != "127.0.0.1" || ep["port"] != float64(1080) {
		t.Fatalf("expected flat SOCKS: %v", ob)
	}
	if bin := os.Getenv("XKIT_XRAY_BIN"); bin != "" {
		if out, err := exec.Command(bin, "run", "-test", "-config", path).CombinedOutput(); err != nil {
			t.Fatalf("AWG SOCKS config: %v %s", err, out)
		}
	}
}

func TestAutomaticChangesRefuseUnrecognizedOutbound(t *testing.T) {
	srv, _, path := setupMTUApplyTest(t, 1340)
	for _, ob := range []string{
		`{"tag":"node-mtu","protocol":"socks","settings":{"address":"127.0.0.1","port":2000,"servers":[]}}`,
		`{"tag":"node-mtu","protocol":"vless","settings":{"vnext":[null]},"streamSettings":{"network":"ws"}}`,
		`{"tag":"node-mtu","protocol":"freedom"}`,
		`{"tag":"node-mtu","protocol":"vless","settings":` + flatPathSettings + `,"streamSettings":{"network":"unknown"}}`,
		`{"tag":"node-mtu","protocol":"vless","settings":` + flatPathSettings + `,"streamSettings":{"network":"ws","security":"tls","sockopt":{"tcpMaxSeg":"1300"}}}`,
		`{"tag":"node-mtu","protocol":"vless","settings":` + flatPathSettings + `,"streamSettings":{"network":"ws","security":"tls"},"other":true}`,
	} {
		raw := `{"outbounds":[` + ob + `]}`
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		srv.SyncNodeMTUs()
		if got, err := os.ReadFile(path); err != nil || string(got) != raw {
			t.Error("startup MTU changed unrecognized outbound", ob)
		}
		if err := srv.setMasterOutboundSOCKS("node-mtu", 1080); err == nil {
			t.Error("AWG replaced unrecognized outbound", ob)
		}
	}
}
