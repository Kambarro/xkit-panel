package systemapi

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

func TestServerDNSInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if hosts, partial := nameservers(path); len(hosts) != 0 || !partial {
		t.Fatal("missing file")
	}
	err := os.WriteFile(path, []byte(`# test
nameserver 127.0.0.53
nameserver ::1 # v6
nameserver not-a-server
nameserver 192.0.2.1
nameserver 192.0.2.2
`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	if hosts, partial := nameservers(path); !partial || !slices.Equal(hosts, []string{"127.0.0.53", "::1", "192.0.2.1", "192.0.2.2"}) ||
		!slices.Equal(hosts[:ResolverLimit], []string{"127.0.0.53", "::1", "192.0.2.1"}) {
		t.Error(hosts, partial)
	}
}

func TestServerDNSAnswers(t *testing.T) {
	req := new(dns.Msg).SetQuestion(checkName, dns.TypeA)
	for _, tc := range []struct {
		name, question, want string
		rcode                int
		tc                   bool
		records              []string
	}{
		{"case", "EXAMPLE.com.", "ok", 0, false, []string{"example.com. 30 IN CNAME test.example.", "test.example. 30 IN A 192.0.2.1"}},
		{"other", "other.example.", "invalid", 0, false, nil},
		{"unrelated", checkName, "empty", 0, false, []string{"other.example. 30 IN A 192.0.2.1"}},
		{"cycle", checkName, "invalid", 0, false, []string{"example.com. 30 IN CNAME example.com."}},
		{"truncated", checkName, "truncated", 0, true, nil},
		{"missing", checkName, "NXDOMAIN", dns.RcodeNameError, false, nil},
		{"failure", checkName, "SERVFAIL", dns.RcodeServerFailure, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(dns.Msg).SetReply(req)
			m.Question[0].Name = tc.question
			m.Rcode = tc.rcode
			m.Truncated = tc.tc
			for _, raw := range tc.records {
				rr, err := dns.NewRR(raw)
				if err != nil {
					t.Fatal(err)
				}
				m.Answer = append(m.Answer, rr)
			}
			got, ips := answerStatus(m, req.Question[0])
			if got != tc.want || (got == "ok") != slices.Equal(ips, []string{"192.0.2.1"}) {
				t.Error(got, ips)
			}
		})
	}
}
