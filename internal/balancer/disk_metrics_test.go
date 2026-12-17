package balancer

import (
	"encoding/json"
	"testing"
)

func TestSampleRootDisk(t *testing.T) {
	m := new(Controller).DefaultSampler()(t.Context())
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]float64
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	used, ok := fields["disk_used_gb"]
	if total := fields["disk_total_gb"]; !ok || total <= 0 || used < 0 || used > total {
		t.Fatalf("root disk missing or invalid: %s", raw)
	}
}
