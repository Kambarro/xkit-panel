package panelupdate

import (
	"slices"
	"testing"
)

func TestCheckpointRoutes(t *testing.T) {
	gates := []string{"2.1.0", "2.1.2"}
	for _, tc := range []struct {
		from, to string
		want     []string
	}{
		{"2.0.0", "2.1.4", []string{"2.1.0", "2.1.2", "2.1.4"}},
		{"2.1.0-dev.1", "2.1.1-dev.1", []string{"2.1.0", "2.1.1-dev.1"}},
		{"2.1.0-dev.1", "2.1.0", []string{"2.1.0"}},
		{"2.0.1-dev.8", "2.1.0-dev.1", []string{"2.1.0-dev.1"}},
		{"2.1.0", "2.1.2", []string{"2.1.2"}},
		{"2.1.0", "2.1.10", []string{"2.1.2", "2.1.10"}},
		{"2.1.2-dev.8", "2.1.2-dev.11", []string{"2.1.2-dev.11"}},
		{"2.1.0-dev.1", "2.0.0", []string{"2.0.0"}},
	} {
		got, e := planSteps(tc.from, tc.to, gates)
		if e != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s -> %s: %v %v", tc.from, tc.to, got, e)
		}
	}
}
func TestCheckpointPolicy(t *testing.T) {
	// The previous public DEV and current MAIN must not require an unpublished release.
	for _, from := range []string{"2.0.0", "2.0.1-dev.8"} {
		for _, target := range []string{"2.1.0-dev.1", "2.1.0"} {
			steps, err := UpdateSteps(from, target)
			if err != nil || !slices.Equal(steps, []string{target}) {
				t.Fatal(from, target, steps, err)
			}
		}
	}
	if IsCheckpoint("2.0.1") {
		t.Fatal("obsolete checkpoint")
	}

	for version, want := range map[string]string{"2.0.1-dev.8": "", "2.1.0-dev.1": "", "2.1.0": "", "2.1.1-dev.1": "2.1.0", "2.1.20": "2.1.0"} {
		if got, e := RequiredCheckpoint(version); e != nil || got != want {
			t.Error(version, got, e)
		}
	}
	if !IsCheckpoint("2.1.0") || IsCheckpoint("2.1.0-dev.1") {
		t.Fatal("wrong checkpoint")
	}
	for _, v := range []string{"", "2.0", "v2.1.0", "2.00.1", "2.1.0-dev.01", "2.1.0-rc.2", "../2.1.0"} {
		if _, e := RequiredCheckpoint(v); e == nil {
			t.Errorf("accepted %q", v)
		}
	}
	for _, gates := range [][]string{{"2.1.1", "2.1.0"}, {"2.1.0", "2.1.0"}, {"2.1.0-dev.2"}, {"broken"}} {
		if _, e := planSteps("2.0.0", "2.1.3", gates); e == nil {
			t.Fatal(gates)
		}
	}
}
