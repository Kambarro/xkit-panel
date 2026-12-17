package subscription

import (
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/miekg/dns"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSingboxDNSIsolation(t *testing.T) {
	bins := findSingboxBinaries(t)
	if len(bins) == 0 {
		t.Skip("no sing-box binaries")
	}
	for _, bin := range bins {
		for _, mode := range []string{"solo", "ru-direct", "antifilter"} {
			t.Run(filepath.Base(filepath.Dir(bin))+"/"+mode, func(t *testing.T) {
				var seen sync.Map
				listen := func(answer string) string {
					pc, e := net.ListenPacket("udp4", "127.0.0.1:0")
					if e != nil {
						t.Fatal(e)
					}
					srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
						m := new(dns.Msg)
						m.SetReply(q)
						for _, v := range q.Question {
							seen.Store(v.Name+answer, true)
							if v.Name == "down.vk.com." {
								m.Rcode = dns.RcodeServerFailure
								continue
							}
							m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: v.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(answer)})
						}
						w.WriteMsg(m)
					})}
					go srv.ActivateAndServe()
					t.Cleanup(func() { srv.Shutdown() })
					return "udp://" + pc.LocalAddr().String()
				}
				conf := routing.DNSConfig{Domestic: "127.0.0.1", Remote: []string{"127.0.0.1"}}
				links := []string{afTestLink}
				profile := SingboxJSON(links, conf)
				if mode == "solo" {
					profile = SingboxSolo(links, AntifilterRules{}, routing.SoloBase(routing.BaseRules{}), 0, conf)
				}
				if mode == "antifilter" {
					profile = SingboxJSONAntifilter(links, AntifilterRules{}, "", conf)
				}
				var cfg map[string]any
				if err := json.Unmarshal([]byte(profile), &cfg); err != nil {
					t.Fatal(err)
				}
				// Only replace the transport and external rule files. Keep generated DNS rules and detours.
				for _, item := range cfg["dns"].(map[string]any)["servers"].([]any) {
					s := item.(map[string]any)
					switch s["tag"] {
					case "local":
						s["address"] = listen("192.0.2.2")
					case "remote":
						s["address"] = listen("192.0.2.1")
					}
				}
				rt := cfg["route"].(map[string]any)
				if sets, ok := rt["rule_set"].([]any); ok {
					for i, x := range sets {
						tag := x.(map[string]any)["tag"]
						sets[i] = map[string]any{"type": "inline", "tag": tag, "rules": []any{map[string]any{"domain": []string{"example-ru.test"}}}}
					}
				}
				cfg["outbounds"] = []any{map[string]any{"type": "direct", "tag": "select"}, map[string]any{"type": "direct", "tag": "direct"}, map[string]any{"type": "block", "tag": "block"}}
				port := freePortSub(t)
				cfg["inbounds"] = []any{map[string]any{"type": "direct", "tag": "fixture", "listen": "127.0.0.1", "listen_port": port}}
				rt["rules"] = append([]any{map[string]any{"inbound": "fixture", "action": "hijack-dns"}}, rt["rules"].([]any)...)
				raw, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				proc := startProcSub(t, bin, string(raw), "run")
				defer proc.kill()
				waitTCPSub(t, port)
				cl := &dns.Client{Timeout: time.Second}
				for d, want := range map[string]string{"bank.ru.": "192.0.2.2", "vk.com.": "192.0.2.2", "cdn.vkuser.net.": "192.0.2.2", "vk.com.example.": "192.0.2.1", "down.vk.com.": "192.0.2.2"} {
					ans, _, err := cl.Exchange(new(dns.Msg).SetQuestion(d, dns.TypeA), fmt.Sprintf("127.0.0.1:%d", port))
					if _, ok := seen.Load(d + want); !ok {
						t.Errorf("%s missing at %s: %v", d, want, err)
					}
					if want == "192.0.2.2" {
						if _, ok := seen.Load(d + "192.0.2.1"); ok {
							t.Errorf("%s reached remote", d)
						}
					}
					if d != "down.vk.com." && (err != nil || len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != want) {
						t.Errorf("%s wrong answer %v", d, err)
					}
				}
			})
		}
	}
}
