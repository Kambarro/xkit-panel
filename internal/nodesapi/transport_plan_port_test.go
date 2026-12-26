package nodesapi

import (
	"encoding/json"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestTransportPlanOriginalPort(t *testing.T) {
	st := providerStore(t)
	api := New(st)
	n := store.Node{ID: "port-preview", Host: "site.invalid", SSHPort: 31000, Tunnel: "hysteria2", Enabled: true, TunnelCfg: `{}`}
	for _, n.Port = range []int{443, 8444} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
		// Missing tunnel settings stop inspection before DNS or SSH.
		p := api.PlanTransport(t.Context(), n.ID, tunnel.WSTLS, 9443)
		data, err := json.Marshal(p)
		var wire struct {
			Original int `json:"original_port"`
		}
		if err != nil || json.Unmarshal(data, &wire) != nil || wire.Original != n.Port || p.Port != 9443 || p.Revision != "" || p.Applicable || p.Reason != "не подтверждены настройки туннеля" {
			t.Errorf("expected original_port=%d on blocked preview: %s", n.Port, data)
		}
	}
}
