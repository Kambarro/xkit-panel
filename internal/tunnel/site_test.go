package tunnel

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestVerifiedSiteEndpoints(t *testing.T) {
	for _, tr := range []Transport{TCPReality, XHTTPReality} {
		for _, x := range []struct {
			cfg, dst, sni string
			names         []string
		}{
			{`{"Port":443}`, "1.1.1.1:443", "cloudflare-dns.com", []string{"cloudflare-dns.com"}},
			{`{"Port":443,"SiteName":"site.example.org","LegacySNI":true}`, "127.0.0.1:8443", "cloudflare-dns.com", []string{"cloudflare-dns.com", "site.example.org"}},
			{`{"Port":443,"SiteName":"site.example.org"}`, "127.0.0.1:8443", "site.example.org", []string{"site.example.org"}},
			{`{"Port":8443,"SiteName":"site.example.org"}`, "127.0.0.1:443", "site.example.org", []string{"site.example.org"}},
		} {
			p := Params{Transport: tr, Host: "192.0.2.1"}
			if err := json.Unmarshal([]byte(x.cfg), &p); err != nil {
				t.Fatal(err)
			}
			node, e := p.NodeInbound()
			if e != nil {
				t.Fatal(e)
			}
			master, e := p.MasterOutbound("n")
			if e != nil {
				t.Fatal(e)
			}
			settings := func(m map[string]any) map[string]any {
				return m["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
			}
			a, b := settings(node), settings(master)
			if a["dest"] != x.dst || !reflect.DeepEqual(a["serverNames"], x.names) || b["serverName"] != x.sni {
				t.Errorf("%s %s: %v %v %v", tr, x.cfg, a["dest"], a["serverNames"], b["serverName"])
			}
		}
	}
}
