package systemapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// A fixed public name avoids sending node or client names to individual resolvers.
const checkName = "example.com."

// Go's Unix resolver reads three valid nameserver entries. A separate
// ceiling bounds network work, never the number of addresses we display.
const ResolverLimit = 3
const MaxDNSChecks = 16

type DNSResult struct {
	Server  string   `json:"server,omitempty"`
	Network string   `json:"network,omitempty"`
	Type    string   `json:"type,omitempty"`
	Status  string   `json:"status"`
	Answers []string `json:"answers,omitempty"`
	MS      int64    `json:"ms"`
}

type DNSReport struct {
	Configured    []string    `json:"configured,omitempty"`
	ResolverLimit int         `json:"resolver_limit,omitempty"`
	Name          string      `json:"name"`
	CheckedAt     int64       `json:"checked_at"`
	System        DNSResult   `json:"system"`
	Checks        []DNSResult `json:"checks"`
	Limited       bool        `json:"limited"`
	Stub          bool        `json:"stub"`
	Upstream      []string    `json:"upstream,omitempty"`
}

// Keep file order and duplicates. Invalid or oversized files are explicitly
// incomplete, not evidence of a DNS timeout. Never read arbitrary data to EOF.
func nameservers(path string) ([]string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, true
	}
	defer f.Close()
	var servers []string
	limited := false
	src := &io.LimitedReader{R: f, N: 65537}
	sc := bufio.NewScanner(src)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || fields[0] != "nameserver" {
			continue
		}
		if len(fields) < 2 {
			limited = true
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil || ip.IsMulticast() || ip.IsUnspecified() || ip.Zone() != "" {
			limited = true
			continue
		}
		servers = append(servers, ip.String())
	}
	return servers, limited || sc.Err() != nil || src.N == 0
}

func dnsInterrupted(parent context.Context) bool {
	// A socket deadline can fire before the context timer signals Done.
	deadline, ok := parent.Deadline()
	return parent.Err() != nil || ok && !time.Now().Before(deadline)
}

func dnsFailure(err error) string {
	var ne net.Error
	var de *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		return "incomplete"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EAFNOSUPPORT):
		return "no_route"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.As(err, &de) && de.IsNotFound:
		return "not_found"
	default:
		return "error"
	}
}

func answerStatus(m *dns.Msg, q dns.Question) (string, []string) {
	if !m.Response || m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 ||
		m.Question[0].Qclass != q.Qclass || m.Question[0].Qtype != q.Qtype || !strings.EqualFold(m.Question[0].Name, q.Name) {
		return "invalid", nil
	}
	if m.Truncated {
		return "truncated", nil
	}
	if m.Rcode != dns.RcodeSuccess {
		if name := dns.RcodeToString[m.Rcode]; name != "" {
			return name, nil
		}
		return "error", nil
	}
	// Only addresses for the question or its CNAME target are evidence.
	name := q.Name
	for range 10 {
		var ips []string
		next := ""
		for _, rr := range m.Answer {
			if rr.Header().Class != dns.ClassINET || !strings.EqualFold(rr.Header().Name, name) {
				continue
			}
			switch r := rr.(type) {
			case *dns.CNAME:
				next = r.Target
			case *dns.A:
				if q.Qtype == dns.TypeA {
					ips = append(ips, r.A.String())
				}
			case *dns.AAAA:
				if q.Qtype == dns.TypeAAAA {
					ips = append(ips, r.AAAA.String())
				}
			}
		}
		if len(ips) > 0 {
			return "ok", ips
		}
		if next == "" {
			return "empty", nil
		}
		name = next
	}
	return "invalid", nil
}

type DNSDial func(context.Context, string, string) (net.Conn, error)

func directDNS(parent context.Context, server, network string, typ uint16) DNSResult {
	return queryDNS(parent, server, network, checkName, typ, (&net.Dialer{}).DialContext)
}

func queryDNS(parent context.Context, server, network, name string, typ uint16, dial DNSDial) DNSResult {
	r := DNSResult{Server: server, Network: network, Type: dns.TypeToString[typ]}
	if dnsInterrupted(parent) {
		r.Status = "incomplete"
		return r
	}
	ip, err := netip.ParseAddr(server)
	if err != nil || ip.IsMulticast() || ip.IsUnspecified() || dial == nil || (network != "tcp" && network != "udp") {
		r.Status = "invalid"
		return r
	}
	q := new(dns.Msg).SetQuestion(name, typ)
	const timeout = 2 * time.Second
	client := dns.Client{Net: network, Timeout: timeout}
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var m *dns.Msg
	raw, err := dial(ctx, network, netip.AddrPortFrom(ip, 53).String())
	if err == nil {
		conn := &dns.Conn{Conn: raw}
		// ExchangeWithConnContext sets socket deadlines but does not watch cancellation.
		stop := context.AfterFunc(parent, func() { conn.Close() })
		m, _, err = client.ExchangeWithConnContext(ctx, q, conn)
		stop()
		conn.Close()
	}
	r.MS = time.Since(start).Milliseconds()
	if dnsInterrupted(parent) {
		r.Status = "incomplete"
	} else if err != nil {
		r.Status = dnsFailure(err)
	} else {
		r.Status, r.Answers = answerStatus(m, q.Question[0])
	}
	return r
}

// LookupIPv4WithDial is for data-plane connections. Do not use a custom Go
// Resolver here: it can still consult the master's hosts file and search list.
func LookupIPv4WithDial(ctx context.Context, host string, servers []string, dial DNSDial) ([]string, error) {
	if len(host) == 0 || len(host) > 254 || strings.ContainsAny(host, `\:`) {
		return nil, errors.New("DNS: invalid name")
	}
	name := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(name); !ok || name == "." {
		return nil, errors.New("DNS: invalid name")
	}
	for _, server := range servers {
		r := queryDNS(ctx, server, "udp", name, dns.TypeA, dial)
		if r.Status == "truncated" {
			r = queryDNS(ctx, server, "tcp", name, dns.TypeA, dial)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		switch r.Status {
		case "ok":
			return r.Answers, nil
		case "empty", "NXDOMAIN":
			return nil, &net.DNSError{Err: "no IPv4 address", IsNotFound: true}
		}
	}
	return nil, errors.New("DNS: no usable IPv4 answer")
}

// CheckServerDNS measures the ordinary system lookup and independent queries.
// A direct reply does not identify which server the system actually used.
func CheckServerDNS(ctx context.Context) DNSReport {
	hosts, limited := nameservers("/etc/resolv.conf")
	r := CheckDNSWithDial(ctx, hosts[:min(len(hosts), MaxDNSChecks)], (&net.Dialer{}).DialContext, func(ctx context.Context, name string) ([]string, error) {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		var out []string
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return out, err
	})
	r.Configured = hosts
	r.Limited = limited || len(hosts) > MaxDNSChecks
	if !limited && len(hosts) != 0 {
		r.ResolverLimit = ResolverLimit
	}
	if slices.Contains(hosts, "127.0.0.53") || slices.Contains(hosts, "127.0.0.54") {
		r.Stub = true
		r.ResolverLimit = 0
		if path, _ := filepath.EvalSymlinks("/etc/resolv.conf"); path == "/run/systemd/resolve/stub-resolv.conf" {
			r.Upstream, limited = nameservers("/run/systemd/resolve/resolv.conf") // inventory only; never contact upstream behind a stub
			r.Limited = r.Limited || limited
		}
	}
	return r
}

// CheckDNSWithDial keeps both the ordinary lookup and all direct :53 queries
// on the caller's network. Missing callbacks never select the host resolver.
func CheckDNSWithDial(ctx context.Context, hosts []string, dial DNSDial, lookupHost func(context.Context, string) ([]string, error)) DNSReport {
	r := DNSReport{Name: checkName, CheckedAt: time.Now().Unix(), Checks: make([]DNSResult, len(hosts)*4)}
	var wg sync.WaitGroup
	wg.Go(func() {
		if lookupHost == nil || dnsInterrupted(ctx) {
			r.System.Status = "incomplete"
			return
		}
		start := time.Now()
		lookup, cancel := context.WithTimeout(ctx, 11*time.Second)
		defer cancel()
		ips, err := lookupHost(lookup, checkName)
		r.System.MS = time.Since(start).Milliseconds()
		if dnsInterrupted(ctx) {
			r.System.Status = "incomplete"
			return
		}
		if err != nil {
			r.System.Status = dnsFailure(err)
			return
		}
		r.System.Status = "empty"
		for _, addr := range ips {
			r.System.Answers = append(r.System.Answers, addr)
			r.System.Status = "ok"
		}
	})
	for i, server := range hosts {
		for j, network := range []string{"udp", "tcp"} {
			for k, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
				wg.Go(func() { r.Checks[i*4+j*2+k] = queryDNS(ctx, server, network, checkName, typ, dial) })
			}
		}
	}
	wg.Wait()
	return r
}
