package subscription

import (
	"fmt"
	"github.com/kambarro/xkit-panel/internal/routing"
	"sync"
	"testing"
)

func legacyIncyBody(links []string, name string, owner routing.AlwaysRules, level int, dns routing.DNSConfig, ar *AntifilterRules) string {
	return Subscription(append(append([]string(nil), links...), IncyPolicy(name, routing.BaseRules{}, owner, level, dns, ar)))
}
func TestIncyBulkWire(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 36 {
		wg.Go(func() {
			owner := routing.AlwaysRules{BlockDomains: []string{"deny.example"}, BlockIPs: []string{"192.0.2.0/24"}, DirectDomains: []string{"direct.example"}}
			if i%2 == 0 {
				owner.ProxyDomains = []string{fmt.Sprintf("proxy%d.example", i)}
			}
			ar := AntifilterFromAlways(owner)
			ar.BlockedDomains = []string{"common.example", fmt.Sprintf("rev%d.example", i%5), "x\"<>&.example"}
			name := fmt.Sprintf("Семья <&> %d", i)
			links := []string{fmt.Sprintf("vless://%d", i), "grpc"}
			links = links[:i%3]
			dns := routing.DefaultDNS()
			dns.Remote = []string{fmt.Sprintf("https://resolver%d.example/dns-query", i)}
			for range 2 {
				want := legacyIncyBody(links, name, owner, i%3, dns, &ar)
				got := IncyAntifilterBody(links, name, owner, i%3, dns, &ar)
				if string(got) != want {
					t.Errorf("wire mismatch %d", i)
				}
				ar.BlockedDomains[1] = "replaced.example"
			}
		})
	}
	wg.Wait()
}
func TestIncyBulkAllocs(t *testing.T) {
	ar := AntifilterRules{BlockedDomains: make([]string, 20000)}
	for i := range ar.BlockedDomains {
		ar.BlockedDomains[i] = fmt.Sprintf("d%d.invalid", i)
	}
	links := []string{"one", "two"}
	dns := routing.DefaultDNS()
	owner := routing.AlwaysRules{}
	want := legacyIncyBody(links, "test", owner, 2, dns, &ar)
	a := testing.AllocsPerRun(5, func() {
		if string(IncyAntifilterBody(links, "test", owner, 2, dns, &ar)) != want {
			t.Fatal("wire mismatch")
		}
	})
	t.Logf("warm allocations: %.0f", a)
	if a > 500 {
		t.Fatalf("%.0f allocations for warm list", a)
	}
}
