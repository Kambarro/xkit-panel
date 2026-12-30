package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestExitDNSRebuild(t *testing.T) {
	const id = awgRegressionNode
	st := testStoreAPI(t)
	s, _ := setupAWGTransportFixture(t, st)
	if _, err := st.DB().Exec(`UPDATE awg_cascades SET enabled=0 WHERE node_id=?`, id); err != nil {
		t.Fatal(err)
	}
	// Start with an authentic node template and simulate the confirmed disk change.
	n := s.getNode(id)
	p := store.ExitDNSPolicy{Common: []string{"9.9.9.9", "tcp://1.1.1.1:53", "https://8.8.8.8/dns-query"}}
	before := s.buildNodeConfig(s.paramsFromCfg(n.Tunnel, n.Host, n.Port, n.TunnelCfg))
	st.SetNodeLastGoodCfg(id, before)
	var cfg map[string]any
	if err := json.Unmarshal([]byte(before), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["dns"].(map[string]any)["servers"] = p.Common
	path := os.Getenv("AWG_TEST_NODE")
	save := func() {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if err := st.SaveExitDNSPolicy(store.ExitDNSPolicy{}, p); err != nil {
		t.Fatal(err)
	}
	if err := st.ActivateExitDNS(id, p, p, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveExitDNSPolicy(p, store.ExitDNSPolicy{Common: []string{"8.8.4.4"}}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		var x struct {
			DNS struct {
				Servers       []string
				QueryStrategy string
			}
		}
		if json.Unmarshal(raw, &x) != nil || x.DNS.QueryStrategy != "UseIPv4" || !slices.Equal(x.DNS.Servers, p.Common) || st.NodeLastGoodCfg(id) != string(raw) {
			t.Fatal("регенерация потеряла подтверждённый DNS")
		}
		if json.Unmarshal(raw, &cfg) != nil {
			t.Fatal("неверный JSON")
		}
		assertIPv4Config(t, cfg)
		b, _ := json.Marshal(map[string]any{"dns": cfg["dns"], "outbounds": cfg["outbounds"]})
		if _, err := serial.LoadJSONConfig(strings.NewReader(string(b))); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.applyTransport(id, tunnel.WSTLS); err != nil {
		t.Fatal(err)
	}
	check()
	st.SetNodeMTU(id, 1360)
	mtuTestWorker(t, path)
	if err := s.reapplyNodeTunnel(id); err != nil {
		t.Fatal(err)
	}
	check()
	cfg["dns"].(map[string]any)["hosts"] = map[string]any{"test.invalid": "127.0.0.1"}
	save()
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.reapplyNodeTunnel(id) == nil || s.applyTransport(id, tunnel.Hysteria2) == nil {
		t.Fatal("перезаписан сторонний DNS")
	}
	if got, err := os.ReadFile(path); err != nil || !slices.Equal(got, old) {
		t.Fatal("сторонняя настройка изменилась")
	}
}

func TestExitDNSMasterPreservesForeign(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, dns := range []string{`"external"`, `{"servers":["9.9.9.9"],"hosts":{}}`, `{"servers":["9.9.9.9"]},"dns":null`} {
		raw := `{"dns":` + dns + `,"outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIP"}}]}`
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		changed, _ := ensureMasterIPv4DNS(path)
		if got, err := os.ReadFile(path); err != nil || changed || string(got) != raw {
			t.Error("изменён посторонний конфиг")
		}
	}
}
