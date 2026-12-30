package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

const awgRegressionNode = "node-awg-regression"

func setupAWGTransportFixture(t *testing.T, st *store.Store) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	t.Setenv("AWG_TEST_NODE", filepath.Join(dir, "node.json"))
	if err := os.Mkdir(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	stubs := map[string]string{
		"ssh": `#!/bin/sh
case "$*" in
  *"ip -j addr show"*) printf '%s\n' '192.0.2.1 23000 192.0.2.2 22' '[]' ;;
  *"ufw status verbose"*) [ "${TEST_BLOCK_UDP:-0}" != 1 ] || exit 1 ;;
  *TLS_CERT_OK*) echo TLS_CERT_OK ;;
  *"base64 -d > /usr/local/etc/xray/config.json"*)
    for remote do :; done
    printf '%s' "$remote" | cut -d "'" -f2 | head -1 | base64 -d > "$AWG_TEST_NODE" || exit 1
    echo active ;;
  *"systemctl restart xray"*) echo active ;;
  *"cat /usr/local/etc/xray/config.json"*) if [ -f "$AWG_TEST_NODE" ];then cat "$AWG_TEST_NODE";else printf '%s' "$AWG_LEGACY_CONFIG";fi ;;
  *) echo OK ;;
esac
`,
		"systemctl": "#!/bin/sh\n[ \"$1\" = is-active ] && echo active\nexit 0\n",
		"ufw":       "#!/bin/sh\nexit 0\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfgPath := filepath.Join(dir, "config.json")
	oldPath := masterConfigPath
	masterConfigPath = cfgPath
	t.Cleanup(func() {
		masterConfigPath = oldPath
		cascadesMu.Lock()
		delete(cascades, awgRegressionNode)
		cascadesMu.Unlock()
	})
	writeAWGRegressionConfig(t, cfgPath, map[string]any{
		"tag": awgRegressionNode, "protocol": "socks",
		"settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": 34715}}},
	})
	if err := st.UpsertNode(store.Node{
		ID: awgRegressionNode, Name: "AWG regression", Host: "192.0.2.2", Port: 443,
		Tunnel: "hysteria2", TunnelCfg: `{"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","sni":"node.example.com","hy2Pass":"old-pass","hy2Obfs":"old-obfs"}`,
		Health: "alive", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAWGCascade(store.AWGCascade{
		NodeID: awgRegressionNode, Port: 51821, MasterPriv: "private", MasterPub: "master",
		NodePub: "node", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, nil, "test", "vpn.example.com")
	n := s.getNode(awgRegressionNode)
	t.Setenv("AWG_LEGACY_CONFIG", legacyMTUConfig(t, s.paramsFromCfg(n.Tunnel, n.Host, n.Port, n.TunnelCfg)))
	return s, cfgPath
}

func writeAWGRegressionConfig(t *testing.T, path string, outbound map[string]any) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"inbounds": []any{}, "outbounds": []any{outbound}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}
}

func awgRegressionOutbound(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, outbound := range cfg.Outbounds {
		if outbound["tag"] == awgRegressionNode {
			return outbound
		}
	}
	t.Fatalf("outbound %s не найден", awgRegressionNode)
	return nil
}

func TestAWGPortDeniedKeepsExistingCascade(t *testing.T) {
	st := testStoreAPI(t)
	srv, cfg := setupAWGTransportFixture(t, st)
	t.Setenv("TEST_BLOCK_UDP", "1")
	_, err := srv.startAWGCascade(awgRegressionNode, "192.0.2.2", 51821)
	if err == nil || !strings.Contains(err.Error(), "51821/udp") {
		t.Fatalf("missing UDP preflight: %v", err)
	}
	if len(st.EnabledAWGCascades()) != 1 || awgRegressionOutbound(t, cfg)["protocol"] != "socks" {
		t.Fatal("cascade changed")
	}
}

func TestApplyTransportDisablesAWGRestore(t *testing.T) {
	st := testStoreAPI(t)
	srv, cfgPath := setupAWGTransportFixture(t, st)

	if err := srv.applyTransport(awgRegressionNode, tunnel.Hysteria2); err != nil {
		t.Fatalf("applyTransport: %v", err)
	}
	// Эмуляция следующего старта панели: сохранённый enabled=1 здесь поднял бы
	// каскад и setMasterOutboundSOCKS снова перезаписал бы outbound ноды.
	srv.RestoreAWGCascades()

	if got := len(st.EnabledAWGCascades()); got != 0 {
		t.Fatalf("после смены транспорта осталось enabled AWG-каскадов: %d", got)
	}
	outbound := awgRegressionOutbound(t, cfgPath)
	if got := outbound["protocol"]; got != "hysteria" {
		t.Fatalf("protocol после applyTransport+Restore=%v, want hysteria", got)
	}
	stream, _ := outbound["streamSettings"].(map[string]any)
	hy2, _ := stream["hysteriaSettings"].(map[string]any)
	if hy2["version"] != float64(2) || hy2["auth"] == "" || hy2["auth"] == "old-pass" {
		t.Fatalf("новый hysteria2 outbound не применён: %#v", hy2)
	}
	var persistedTransport string
	if err := st.DB().QueryRow(`SELECT tunnel FROM nodes WHERE id=?`, awgRegressionNode).Scan(&persistedTransport); err != nil {
		t.Fatal(err)
	}
	if persistedTransport != "hysteria2" {
		t.Fatalf("nodes.tunnel=%q, want hysteria2", persistedTransport)
	}
}

func TestNodesReportsActiveAWGCascade(t *testing.T) {
	st := testStoreAPI(t)
	srv, _ := setupAWGTransportFixture(t, st)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)

	srv.nodes(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("nodes: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got []struct {
		ID         string `json:"id"`
		Tunnel     string `json:"tunnel"`
		XrayTunnel string `json:"xray_tunnel"`
		AWG        bool   `json:"awg_cascade"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Tunnel != "awg" || got[0].XrayTunnel != "hysteria2" || !got[0].AWG {
		t.Fatalf("фактический AWG-каскад не отражён в /api/nodes: %+v", got)
	}
}

func TestAWGStartErrorReachesHTTP(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: awgRegressionNode, Host: "192.0.2.2", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	ssh := `#!/bin/sh
case "$*" in
 *"ip -j addr show"*) printf '%s\n' '192.0.2.1 23000 192.0.2.2 22' '[]' ;;
 *"ufw status verbose"*) exit 0 ;;
 *"9101/tunnel"*) echo 'agent unavailable' >&2; exit 1 ;;
 *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(ssh), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/awg-cascade", strings.NewReader(`{"id":"`+awgRegressionNode+`","action":"start"}`))

	srv.awgCascadeHandler(rec, req)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "agent unavailable") {
		t.Fatalf("ошибка агента потеряна: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ok":true`) || len(st.EnabledAWGCascades()) != 0 {
		t.Fatalf("неуспешный start выглядит успешным: %s", rec.Body.String())
	}
}

func TestTransportUIHasSingleAWGOption(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "cmd", "panel", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	if got := strings.Count(html, `['awg','AmneziaWG']`); got != 1 {
		t.Fatalf("пункт AWG в выборе транспорта повторён %d раз", got)
	}
	if !strings.Contains(html, "AmneziaWG (каскад)") {
		t.Fatal("UI не показывает AmneziaWG как активный каскад")
	}
}

func TestAWGStopRestoresPersistedTransport(t *testing.T) {
	st := testStoreAPI(t)
	srv, cfgPath := setupAWGTransportFixture(t, st)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/awg-cascade", strings.NewReader(`{"id":"`+awgRegressionNode+`","action":"stop"}`))

	srv.awgCascadeHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stop: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := len(st.EnabledAWGCascades()); got != 0 {
		t.Fatalf("после HTTP stop осталось enabled AWG-каскадов: %d", got)
	}
	outbound := awgRegressionOutbound(t, cfgPath)
	if got := outbound["protocol"]; got != "hysteria" {
		t.Fatalf("protocol после HTTP stop=%v, want hysteria", got)
	}
	stream, _ := outbound["streamSettings"].(map[string]any)
	hy2, _ := stream["hysteriaSettings"].(map[string]any)
	if hy2["auth"] != "old-pass" {
		t.Fatalf("stop не восстановил сохранённые параметры: %#v", hy2)
	}
	var persistedTransport string
	if err := st.DB().QueryRow(`SELECT tunnel FROM nodes WHERE id=?`, awgRegressionNode).Scan(&persistedTransport); err != nil {
		t.Fatal(err)
	}
	if persistedTransport != "hysteria2" {
		t.Fatalf("nodes.tunnel=%q после stop, want hysteria2", persistedTransport)
	}
}
