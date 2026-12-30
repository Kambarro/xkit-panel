package securityapi

import "testing"

func TestSSHPolicyAdmission(t *testing.T) {
	for _, c := range []struct {
		name, ports, nft string
		banned, ok       bool
	}{
		{"both", "22123,22", "verified", false, true}, {"on-demand", "22123,22", "pending", false, true},
		{"no-reserve", "22123", "verified", false, false}, {"missing", "22123,22", "missing", false, false},
		{"no-primary", "22", "verified", false, false}, {"banned-peer", "22123,22", "verified", true, false},
		{"drift", "22123,22", "drift", false, false}, {"empty", "22123,22", "", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := masterReport{Listener: true, Fallback: true, Fail2banSnapshot: Fail2banSnapshot{ServiceActive: true, Enabled: true, JailActive: true, NFT: c.nft, NFTAction: "nftables", Ports: map[string]string{"nftables": c.ports}, TCP: map[string]bool{"nftables": true}, Status: "Currently banned: 0\nBanned IP list:"}}
			if c.banned {
				r.Status = "Currently banned: 1\nBanned IP list: 192.0.2.7"
				r.Members = []string{"192.0.2.7"}
			}
			if got := r.allowsSSHChange(22123, "192.0.2.7"); got != c.ok {
				t.Fatalf("admission=%v", got)
			}
			r.Fallback = false
			if r.allowsSSHChange(22123, "192.0.2.7") {
				t.Fatal("missing listener accepted")
			}
		})
	}
}
