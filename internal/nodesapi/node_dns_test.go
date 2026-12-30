package nodesapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

func dnsFixture(t *testing.T, script string) (*API, store.Node) {
	t.Helper()
	st := provisionFixture(t, script)
	n := store.Node{ID: "edge", Host: "127.0.0.1", Enabled: true, SSHPort: 41234}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	return New(st), n
}

func TestNodeDNSUnavailable(t *testing.T) {
	for _, script := range []string{`/bin/cat >/dev/null; echo SECRET; exit 255`, `/bin/cat >/dev/null; echo SECRET`, `/bin/cat >/dev/null; echo '{}'`} {
		a, n := dnsFixture(t, script)
		got, err := a.CheckNodeDNS(t.Context(), n)
		if !reflect.DeepEqual(got, NodeDNSReport{}) || err != ErrNodeDNSUnavailable {
			t.Fatal("management failure must give no DNS verdict or raw output", got, err)
		}
	}
}

const dnsLocalShell = `case "$*" in *"-p 41234 "*"root@127.0.0.1 sh -s") exec /bin/sh -s;; *) exit 11;; esac`
const dnsNodeConfig = "/usr/local/etc/xray/config.json"

func dnsNamespace(t *testing.T, config string) (*API, store.Node) {
	t.Helper()
	if os.Getenv("XKIT_NODE_DNS_NETNS") != "yes" || os.Getenv("TMPDIR") != "/run/xkit-dns-test" {
		t.Skip("requires scripts/test-node-dns.sh")
	}
	if err := os.WriteFile(dnsNodeConfig, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(dnsNodeConfig); err != nil || string(b) != config {
			t.Error("node config changed")
		}
	})
	return dnsFixture(t, dnsLocalShell)
}

func dnsReply(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg).SetReply(q)
	h := dns.RR_Header{Name: "example.com.", Rrtype: q.Question[0].Qtype, Class: dns.ClassINET}
	if h.Rrtype == dns.TypeA {
		m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("192.0.2.9")}}
	} else {
		m.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::9")}}
	}
	return m
}

func TestNodeDNSNamespace(t *testing.T) {
	a, n := dnsNamespace(t, `{"dns":{"servers":["127.0.0.4","tcp://[::1]:53","2001:db8::2"]}}`)
	for _, host := range []string{"127.0.0.2", "127.0.0.3", "::1", "127.0.0.4"} {
		for _, network := range []string{"udp", "tcp"} {
			ready := make(chan struct{})
			srv := &dns.Server{Addr: net.JoinHostPort(host, "53"), Net: network, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				if len(q.Question) != 1 || q.Question[0].Name != "example.com." || q.Question[0].Qclass != dns.ClassINET {
					t.Error("unexpected DNS question", q)
					return
				}
				if host == "127.0.0.2" && network == "udp" {
					return
				}
				if err := w.WriteMsg(dnsReply(q)); err != nil {
					t.Error(err)
				}
			})}
			done := make(chan error, 1)
			go func() { done <- srv.ListenAndServe() }()
			select {
			case <-ready:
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
	r, err := a.CheckNodeDNS(context.Background(), n)
	if err != nil || r.Name != "example.com." || r.CheckedAt == 0 || r.System.Status != "ok" || r.System.MS < 900 || len(r.System.Answers) != 2 || len(r.Checks) != 12 || r.Limited || strings.Join(r.XrayDisk, ",") != "127.0.0.4,::1,2001:db8::2" || len(r.XrayChecks) != 10 {
		t.Fatal(err, r)
	}
	for xray, checks := range [][]systemapi.DNSResult{r.Checks, r.XrayChecks} {
		seen := map[string]bool{}
		for _, c := range checks {
			k := c.Server + c.Network + c.Type
			want := "ok"
			if c.Server == "127.0.0.2" && c.Network == "udp" {
				want = "timeout"
			}
			if c.Server == "2001:db8::2" {
				want = "no_route"
			}
			answer := map[string]string{"A": "192.0.2.9", "AAAA": "2001:db8::9"}[c.Type]
			if seen[k] || c.Status != want || (want == "ok" && strings.Join(c.Answers, ",") != answer) || (xray == 1 && c.Server == "::1" && c.Network != "tcp") {
				t.Error(k, c, want)
			}
			seen[k] = true
		}
	}
	t.Logf("first UDP silent, TCP replies; NSS fallback %d ms; %d system, %d Xray checks", r.System.MS, len(r.Checks), len(r.XrayChecks))
}
func TestNodeDNSProtectedNamespace(t *testing.T) {
	a, n := dnsNamespace(t, `{"dns":{"servers":["https://dns.google/dns-query","tls://[2606:4700:4700::1111]","https://1.1.1.1/dns-query"]}}`)
	cert, err := tls.LoadX509KeyPair("/run/node.crt", "/run/node.key")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	for _, host := range []string{"8.8.8.8", "1.1.1.1"} {
		l, err := tls.Listen("tcp", host+":443", cfg)
		if err != nil {
			t.Fatal(err)
		}
		srv := http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" || r.URL.RequestURI() != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" || r.Host != "dns.google" || r.TLS.ServerName != "dns.google" {
				t.Error("unexpected HTTP request", r.Host, r.Method)
				return
			}
			raw, err := io.ReadAll(r.Body)
			var q dns.Msg
			if err != nil || q.Unpack(raw) != nil || len(q.Question) != 1 || q.Question[0].Name != "example.com." {
				t.Error("invalid DNS query")
				return
			}
			if q.Question[0].Qtype == dns.TypeAAAA {
				http.Redirect(w, r, "https://dns.google/forbidden", 307)
				return
			}
			response, err := dnsReply(&q).Pack()
			if err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(response)
		})}
		go srv.Serve(l)
		t.Cleanup(func() { srv.Close() })
	}
	l, err := tls.Listen("tcp", "[2606:4700:4700::1111]:853", cfg)
	if err != nil {
		t.Fatal(err)
	}
	dot := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := dnsReply(q)
		if q.Question[0].Qtype == dns.TypeAAAA {
			reply.Id++
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})}
	go dot.ActivateAndServe()
	t.Cleanup(func() { dot.Shutdown() })
	r, err := a.CheckNodeDNS(t.Context(), n)
	if err != nil || r.XrayLimited || len(r.XrayChecks) != 6 || strings.Join(r.XrayDisk, ",") != "dns.google,2606:4700:4700::1111,1.1.1.1" {
		t.Fatal(err, r)
	}
	for i, want := range []string{"doh:ok", "doh:invalid", "dot:ok", "dot:invalid", "doh:tls", "doh:tls"} {
		c := r.XrayChecks[i]
		if c.Network+":"+c.Status != want || (i < 2 && c.Server != "8.8.8.8") {
			t.Error(c, want)
		}
	}
}

func TestNodeDNSUnsupportedNamespace(t *testing.T) {
	a, n := dnsNamespace(t, `{"other":"SECRET","dns":{"servers":["https://dns.google/dns-query?token=SECRET","https://user:SECRET@1.1.1.1/dns-query","tcp://127.0.0.1:22",{"address":"127.0.0.1","port":9101},"https://127.0.0.1/dns-query","https://unknown.example/SECRET"]}}`)
	r, err := a.CheckNodeDNS(t.Context(), n)
	out, _ := json.Marshal(r)
	if err != nil || !r.XrayLimited || len(r.XrayChecks) != 0 || len(r.XrayDisk) == 0 || r.XrayDisk[0] != "dns.google" || r.XrayDisk[len(r.XrayDisk)-1] != "unknown.example" || strings.Contains(string(out), "SECRET") {
		t.Fatal(err, r)
	}
}
func TestNodeDNSMalformedReport(t *testing.T) {
	valid := `{"system":{"status":"timeout","ms":11000},"checked_at":42,"checks":[],"limited":true,"stub":false,"xray_disk":[],"xray_checks":[],"xray_limited":true}`
	if report, err := parseNodeDNS(valid); err != nil || report.System.Status != "timeout" {
		t.Fatal(err, report)
	}
	for _, s := range []string{
		strings.Replace(valid, `,"ms":11000`, "", 1),
		strings.Replace(valid, `"stub":false`, `"stub":true`, 1),
		strings.Replace(valid, `"limited":true`, `"limited":false`, 1),
		strings.Replace(valid, `"xray_limited":true`, `"xray_limited":false`, 1),
		strings.Replace(valid, `"timeout"`, `"SECRET"`, 1),
		strings.Replace(valid, `"xray_disk":[]`, `"xray_disk":["https://unknown.example/SECRET"]`, 1),
		strings.Replace(valid, `"checks":[]`, `"checks":[],"checks":[]`, 1),
		strings.Replace(valid, `"stub":false`, `"stub":false,"upstream":["192.0.2.2"]`, 1),
		strings.Replace(valid, `"stub":false`, `"stub":false,"private":"SECRET"`, 1),
		valid + valid, strings.Repeat(" ", 256<<10) + valid,
	} {
		report, err := parseNodeDNS(s)
		if err != ErrNodeDNSUnavailable || !reflect.DeepEqual(report, NodeDNSReport{}) {
			t.Error("accepted inconsistent result", report)
		}
	}
}

func TestNodeDNSPacket(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	for _, tc := range []struct {
		name, want string
		change     func(*dns.Msg)
	}{
		{"unrelated", "empty", func(m *dns.Msg) { m.Answer[0].Header().Name = "other.example." }},
		{"question", "invalid", func(m *dns.Msg) { m.Question[0].Name = "other.example." }},
		{"type", "invalid", func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeAAAA }},
		{"opcode", "invalid", func(m *dns.Msg) { m.Opcode = dns.OpcodeStatus }},
		{"request", "invalid", func(m *dns.Msg) { m.Response = false }},
		{"truncated", "truncated", func(m *dns.Msg) { m.Truncated = true }},
		{"servfail", "SERVFAIL", func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }},
		{"alias", "ok", func(m *dns.Msg) {
			m.Answer[0].Header().Name = "other.example."
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: "example.com.", Class: dns.ClassINET, Rrtype: dns.TypeCNAME}, Target: "other.example."})
		}},
	} {
		m := dnsReply(q.Copy())
		tc.change(m)
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		status, ips := nodeDNSAnswer(b, dns.TypeA)
		if status != tc.want || (len(ips) > 0) != (tc.want == "ok") {
			t.Error(tc.name, status, ips)
		}
	}
}

func TestNodeDNSManagementPin(t *testing.T) {
	a, n := dnsFixture(t, `/usr/bin/touch "$TRACE"; /bin/cat >/dev/null; exit 1`)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.CheckNodeDNS(ctx, n); err != ErrNodeDNSUnavailable {
		t.Fatal(err)
	}
	n.SSHPort++
	if _, err := a.CheckNodeDNS(t.Context(), n); err != ErrNodeDNSUnavailable {
		t.Fatal(err)
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) {
		t.Error("command attempted on a stale or cancelled target")
	}
}
