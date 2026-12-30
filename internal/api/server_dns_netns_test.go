package api

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Only the isolated runner owns port 53 and its resolver configuration.
func TestServerDNSNamespace(t *testing.T) {
	if os.Getenv("XKIT_DNS_NETNS") != "yes" {
		t.Skip("requires scripts/test-server-dns.sh")
	}
	for _, host := range []string{"127.0.0.2", "127.0.0.3", "::1"} {
		for _, proto := range []string{"udp", "tcp"} {
			started := make(chan struct{})
			srv := &dns.Server{Addr: net.JoinHostPort(host, "53"), Net: proto, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				if host == "127.0.0.2" && proto == "udp" {
					return
				}
				m := new(dns.Msg).SetReply(r)
				q := r.Question[0]
				if q.Name != "example.com." {
					t.Errorf("unexpected name %s", q.Name)
					return
				}
				if q.Qtype == dns.TypeA {
					m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.10")}}
				}
				if err := w.WriteMsg(m); err != nil {
					t.Error(err)
				}
			})}
			done := make(chan error, 1)
			go func() { done <- srv.ListenAndServe() }()
			select {
			case <-started:
			case err := <-done:
				t.Fatal(err)
			}
			t.Cleanup(func() {
				srv.Shutdown()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
		}
	}
	s, owner := newAPITestServer(t)
	old := masterConfigPath
	t.Cleanup(func() { masterConfigPath = old })
	masterConfigPath = filepath.Join(t.TempDir(), "config.json")
	original := `{"dns":{"servers":["https://resolver.example/private?token=SECRET"]}}`
	if err := os.WriteFile(masterConfigPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	req := migrationRequest(`{}`)
	req.URL.Path = dnsCheckPath
	owner(req)
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, req)
	var data struct {
		Xray   []string `json:"xray_disk"`
		System struct {
			Status  string
			Answers []string
			MS      int64
		} `json:"system"`
		Checks []struct {
			Server, Network, Type, Status string
			Answers                       []string
		} `json:"checks"`
	}
	body := w.Body.String()
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &data) != nil || strings.Contains(body, "SECRET") || strings.Contains(body, "private") || len(data.Xray) != 1 || data.Xray[0] != "resolver.example" {
		t.Fatal(w.Code, body)
	}
	if len(data.Checks) != 12 || data.System.Status != "ok" || strings.Join(data.System.Answers, ",") != "192.0.2.10" || data.System.MS < 900 {
		t.Fatal("missing resolver evidence", body)
	}
	seen := map[string]bool{}
	for _, c := range data.Checks {
		key := c.Server + c.Network + c.Type
		want := "ok"
		if c.Server == "127.0.0.2" && c.Network == "udp" {
			want = "timeout"
		} else if c.Type == "AAAA" {
			want = "empty"
		}
		if seen[key] || c.Status != want || (want == "ok" && strings.Join(c.Answers, ",") != "192.0.2.10") {
			t.Error(key, c.Status, want)
		}
		seen[key] = true
	}
	if b, err := os.ReadFile(masterConfigPath); err != nil || string(b) != original {
		t.Fatal("config changed")
	}
	t.Logf("first UDP silent, TCP replies; system fallback %d ms; %d direct checks", data.System.MS, len(seen))
}
