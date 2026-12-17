package antifilter

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"net/netip"
	"testing"
)

func TestTraceSourceProof(t *testing.T) {
	e := newTestEnv(t)
	src := []byte("192.0.2.0/24\n192.0.2.1\n")
	path := e.m.cachePath("subnet")
	if err := WriteAtomic(path, src); err != nil {
		t.Fatal(err)
	}
	st := store.AntifilterState{Source: "live", Sources: []string{"subnet"}, Digests: map[string]string{"subnet": digest(src)}}
	check := func(ip string, want int) {
		t.Helper()
		hits, err := e.m.TraceSources(t.Context(), st, netip.MustParseAddr(ip))
		if err != nil || len(hits) != want || want > 0 && hits[0] != "subnet.lst · 192.0.2.1/32" {
			t.Fatal(hits, err)
		}
	}
	check("192.0.2.1", 1)
	check("198.51.100.1", 0)
	st.Source = "fallback"
	check("192.0.2.1", 0)
	st.Source = "cache"
	if err := WriteAtomic(path, []byte("192.0.2.1\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.TraceSources(t.Context(), st, netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Fatal("unverified source attributed")
	}
}
