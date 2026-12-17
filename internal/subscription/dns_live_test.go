package subscription

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/miekg/dns"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two local resolvers give different answers. Only addresses and ports are test
// fixtures; use the profile's actual DNS policy through Xray's DNS outbound.
func TestSoloDomesticDNSRules(t *testing.T) {
	base := routing.SoloBase(routing.BaseRules{})
	clash := ClashYAMLRouting([]string{afTestLink}, routing.ClashRules(base.DirectSites, nil, nil, base.DirectIP, nil, nil))
	if !strings.Contains(clash, `"+.vk.com":`) {
		t.Error("Clash lacks domestic DNS for vk.com")
	}
	var cfg struct {
		DNS struct {
			Rules []struct {
				DomainSuffix []string `json:"domain_suffix"`
				Server       string
			}
		}
	}
	if err := json.Unmarshal([]byte(SingboxSolo([]string{afTestLink}, AntifilterRules{}, base, 0)), &cfg); err != nil {
		t.Fatal(err)
	}
	for _, rule := range cfg.DNS.Rules {
		if rule.Server == "local" && slices.Contains(rule.DomainSuffix, "vk.com") {
			return
		}
	}
	t.Error("sing-box lacks domestic DNS for vk.com")
}
func TestXrayProfileDNSLive(t *testing.T) {
	for _, mode := range []string{"solo", "ru-direct", "antifilter"} {
		for _, transport := range []string{"udp", "doh"} {
			t.Run(mode+"/"+transport, func(t *testing.T) { checkProfileDNS(t, mode, transport) })
		}
	}
}
func checkProfileDNS(t *testing.T, mode, transport string) {
	bin := findXrayBinary(t)
	if bin == "" {
		t.Skip("Xray not installed")
	}
	// Do not let geoip:private hide a wrong resolver route on loopback.
	asset := writeClientGeoPrivate(t, 10)
	var paths sync.Map
	reply := func(q *dns.Msg, answer, addr string) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(q)
		for _, v := range q.Question {
			src, _, _ := net.SplitHostPort(addr)
			paths.Store(v.Name+answer, src)
			if v.Name == "down.vk.com." && answer == "192.0.2.2" {
				m.Rcode = dns.RcodeServerFailure
				continue
			}
			if v.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: v.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(answer)})
			}
		}
		return m
	}
	responder := func(answer string) (string, int) {
		if transport == "doh" {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 || r.TLS == nil || r.URL.Path != "/dns-query" {
					t.Error("not DoH over HTTP/2")
					w.WriteHeader(400)
					return
				}
				var raw []byte
				var err error
				if r.Method == "GET" {
					raw, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
				} else {
					raw, err = io.ReadAll(io.LimitReader(r.Body, 65536))
				}
				q := new(dns.Msg)
				if err != nil || q.Unpack(raw) != nil {
					w.WriteHeader(400)
					return
				}
				packed, err := reply(q, answer, r.RemoteAddr).Pack()
				if err != nil {
					w.WriteHeader(500)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(packed)
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			t.Cleanup(srv.Close)
			ca := filepath.Join(t.TempDir(), "test-ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SSL_CERT_FILE", ca)
			return srv.URL + "/dns-query", 0
		}
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(reply(q, answer, w.RemoteAddr().String())) })}
		go srv.ActivateAndServe()
		t.Cleanup(func() { srv.Shutdown() })
		return "127.0.0.1", pc.LocalAddr().(*net.UDPAddr).Port
	}
	ra, remote := responder("192.0.2.1")
	la, local := responder("192.0.2.2")
	conf := routing.DNSConfig{Domestic: la, Remote: []string{ra}}
	links := []string{afTestLink}
	profile := SoloXray(links, nil, false, conf)
	switch mode {
	case "ru-direct":
		profile = XrayJSONRouting(links, nil, conf)
	case "antifilter":
		profile = XrayJSONAntifilter(links, nil, AntifilterRules{BlockedDomains: []string{"control.example"}}, "", conf)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(profile), &cfg); err != nil {
		t.Fatal(err)
	}
	servers := cfg["dns"].(map[string]any)["servers"].([]any)
	if transport == "udp" {
		servers[0] = map[string]any{"address": servers[0], "port": remote}
		servers[1].(map[string]any)["port"] = local
	}
	port := freePortSub(t)
	cfg["inbounds"] = []any{map[string]any{"tag": "dns-test", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1", "port": 53, "network": "tcp,udp"}}}
	// Preserve profile rules; distinguish egress paths with loopback source IPs.
	socks := freePortSub(t)
	for socks == port {
		socks = freePortSub(t)
	}
	cfg["inbounds"] = append(cfg["inbounds"].([]any), map[string]any{"protocol": "socks", "port": socks, "listen": "127.0.0.1", "tag": "socks"})
	obs := cfg["outbounds"].([]any)
	for i, o := range obs {
		tag := o.(map[string]any)["tag"]
		if tag == "block" {
			continue
		}
		src := "127.0.0.3"
		if tag == "direct" {
			src = "127.0.0.2"
		}
		obs[i] = map[string]any{"protocol": "freedom", "tag": tag, "sendThrough": src, "settings": map[string]any{"domainStrategy": "UseIPv4"}}
	}
	cfg["outbounds"] = append(obs, map[string]any{"protocol": "dns", "tag": "test-dns"})
	rt := cfg["routing"].(map[string]any)
	rt["rules"] = append([]any{map[string]any{"type": "field", "inboundTag": []string{"dns-test"}, "outboundTag": "test-dns"}}, rt["rules"].([]any)...)
	cfg["dns"].(map[string]any)["hosts"] = map[string]any{"www.vk.com": "127.0.0.1", "control.example": "127.0.0.1"}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proc := startClientSubAsset(t, bin, string(raw), asset)
	defer proc.kill()
	waitTCPSub(t, port)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprint(w, ip)
	}))
	defer site.Close()
	for host, want := range map[string]string{"www.vk.com": "127.0.0.2", "control.example": "127.0.0.3"} {
		_, got, e := socksGETSub(fmt.Sprintf("127.0.0.1:%d", socks), strings.Replace(site.URL, "127.0.0.1", host, 1), 2*time.Second)
		if e != nil || got != want {
			t.Errorf("HTTP %s got %s want %s %v", host, got, want, e)
		}
	}
	cases := map[string]string{"bank.ru.": "192.0.2.2", "example-ru.test.": "192.0.2.2", "vk.com.": "192.0.2.2", "vk.com.example.": "192.0.2.1", "other.test.": "192.0.2.1"}
	for _, token := range routing.RUSites() {
		if d, ok := strings.CutPrefix(token, "domain:"); ok {
			cases["sub."+d+"."] = "192.0.2.2"
		}
	}
	for domain, want := range cases {
		cl := &dns.Client{Timeout: 2 * time.Second}
		ans, _, err := cl.Exchange(new(dns.Msg).SetQuestion(domain, dns.TypeA), fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil || len(ans.Answer) != 1 {
			t.Fatalf("%s: %v %v %s", domain, ans, err, proc.log())
		}
		if src, ok := paths.Load(domain + want); !ok || want == "192.0.2.2" && src != "127.0.0.2" {
			t.Errorf("DNS %s source %v", domain, src)
		}
		if want == "192.0.2.2" {
			if src, ok := paths.Load(domain + "192.0.2.1"); ok {
				t.Errorf("%s duplicate query via %v", domain, src)
			}
		}
		if got := ans.Answer[0].(*dns.A).A.String(); got != want {
			t.Errorf("%s resolver marker %s want %s", domain, got, want)
		}
	}
	cl := &dns.Client{Timeout: 2 * time.Second}
	cl.Exchange(new(dns.Msg).SetQuestion("down.vk.com.", dns.TypeA), fmt.Sprintf("127.0.0.1:%d", port))
	if _, ok := paths.Load("down.vk.com.192.0.2.2"); !ok {
		t.Fatal("failure not exercised")
	}
	if src, ok := paths.Load("down.vk.com.192.0.2.1"); ok {
		t.Errorf("domestic fallback reached remote via %v", src)
	}
}
