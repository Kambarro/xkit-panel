package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureMasterSniffingIdempotent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	cfg := `{"inbounds":[
		{"tag":"vless-reality","protocol":"vless","settings":{}},
		{"tag":"api-in","protocol":"dokodemo-door","settings":{}}
	]}`
	if err := os.WriteFile(p, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := ensureMasterSniffing(p)
	if err != nil || !changed {
		t.Fatalf("first run changed=%v err=%v", changed, err)
	}
	var got struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	data, _ := os.ReadFile(p)
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	sn, _ := got.Inbounds[0]["sniffing"].(map[string]any)
	if sn == nil || sn["enabled"] != true || sn["routeOnly"] != true {
		t.Fatalf("sniffing not applied: %v", got.Inbounds[0]["sniffing"])
	}
	if got.Inbounds[1]["sniffing"] != nil {
		t.Fatalf("non-vless inbound must stay untouched")
	}
	if changed, err := ensureMasterSniffing(p); err != nil || changed {
		t.Fatalf("second run changed=%v err=%v, want false", changed, err)
	}
}
