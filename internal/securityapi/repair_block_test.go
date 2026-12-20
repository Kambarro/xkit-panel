package securityapi

import (
	"encoding/json"
	"testing"
)

func TestRepairBlockContract(t *testing.T) {
	for _, v := range []any{&Fail2banState{}, &NodeFirewall{}} {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if _, ok := m["repair_block"]; ok {
			t.Fatal("unexpected block")
		}
		if err := json.Unmarshal([]byte(`{"repair_block":"fixture"}`), v); err != nil {
			t.Fatal(err)
		}
		raw, e = json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if err := json.Unmarshal(raw, &m); err != nil || m["repair_block"] != "fixture" {
			t.Errorf("%T lost reason", v)
		}
	}
}
