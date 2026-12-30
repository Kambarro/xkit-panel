package dnssystem

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kambarro/xkit-panel/internal/systemapi"
	"github.com/miekg/dns"
)

const name = "example.com."

func acceptable(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.Is4In6() && ip.Zone() == "" && (!ip.Is4() || ip.As4()[0] != 0 && ip.As4()[0] < 224 && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip))
}

// A socket deadline may fire just before the parent timer signals Done.
func interrupted(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(deadline)
}

// A resolver answering over TCP alone cannot protect a UDP timeout. Do not let
// the library silently retry a truncated packet over the other transport.
func probe(ctx context.Context, ip, network string, typ uint16) systemapi.DNSResult {
	r := systemapi.DNSResult{Server: ip, Network: network, Type: dns.TypeToString[typ], Status: "invalid"}
	q := new(dns.Msg).SetQuestion(name, typ)
	client := dns.Client{Net: network, Timeout: 2 * time.Second}
	start := time.Now()
	var m *dns.Msg
	conn, err := client.DialContext(ctx, net.JoinHostPort(ip, "53"))
	if err == nil {
		// ExchangeWithConnContext sets deadlines but does not interrupt a read on cancel.
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		m, _, err = client.ExchangeWithConnContext(ctx, q, conn)
		stop()
		conn.Close()
	}
	r.MS = time.Since(start).Milliseconds()
	if interrupted(ctx) {
		r.Status = "incomplete"
		return r
	}
	if err != nil {
		r.Status = "error"
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			r.Status = "timeout"
		}
		return r
	}
	if !m.Response || m.Truncated || m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		return r
	}
	if m.Rcode != dns.RcodeSuccess {
		if status := dns.RcodeToString[m.Rcode]; status != "" {
			r.Status = status
		}
		return r
	}
	// An empty NOERROR answer may be NODATA, but a referral is not.
	if len(m.Answer) == 0 {
		if len(m.Ns) == 0 || slices.ContainsFunc(m.Ns, func(rr dns.RR) bool {
			soa, ok := rr.(*dns.SOA)
			return ok && soa.Hdr.Class == dns.ClassINET && dns.IsSubDomain(soa.Hdr.Name, name)
		}) {
			r.Status = "empty"
		}
		return r
	}
	for _, rr := range m.Answer {
		h := rr.Header()
		if h.Class != dns.ClassINET || h.Name != name || h.Rrtype != typ {
			continue
		}
		var a net.IP
		switch v := rr.(type) {
		case *dns.A:
			a = v.A
		case *dns.AAAA:
			a = v.AAAA
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(a)
		if typ == dns.TypeA {
			addr = addr.Unmap()
		}
		if !ok || !acceptable(addr) {
			return r
		}
		r.Answers = append(r.Answers, addr.String())
	}
	if len(r.Answers) > 0 {
		r.Status = "ok"
	}
	return r
}

func (r *Response) preflight(ctx context.Context) bool {
	r.Checks = make([]systemapi.DNSResult, len(r.Proposed)*4)
	var wg sync.WaitGroup
	for i, ip := range r.Proposed {
		for j, network := range []string{"udp", "tcp"} {
			for k, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
				wg.Go(func() { r.Checks[i*4+j*2+k] = probe(ctx, ip, network, typ) })
			}
		}
	}
	wg.Wait()
	for _, c := range r.Checks {
		// A is mandatory for each server and transport, even when AAAA is absent.
		if c.Status != "ok" && !(c.Type == "AAAA" && c.Status == "empty") {
			return false
		}
		if c.MS >= int64(r.ProbeSeconds)*1000 || c.Network == "udp" && r.Timeout > 0 && c.MS >= int64(r.Timeout)*1000 {
			return false
		}
	}
	return len(r.Checks) > 0 && ctx.Err() == nil
}

// Only this resolver experiences the simulated loss. Let Go choose the next
// server and use the real configured timeout, without touching live traffic.
func lookup(ctx context.Context, servers []string) *systemapi.DNSResult {
	r := &systemapi.DNSResult{Status: "error"}
	start := time.Now()
	resolver := net.DefaultResolver
	if len(servers) > 1 {
		// One-based position of the last dial, including UDP -> TCP retries.
		var position atomic.Int32
		resolver = &net.Resolver{PreferGo: true, Dial: func(c context.Context, network, addr string) (net.Conn, error) {
			last := int(position.Load())
			for i, ip := range servers {
				if addr != net.JoinHostPort(ip, "53") {
					continue
				}
				// Allow the next server, a retry, or a new round from the primary.
				if last < 0 || !(i == last || i+1 == last || i == 0) {
					break
				}
				position.Store(int32(i + 1))
				if i == 0 {
					<-c.Done()
					return nil, c.Err()
				}
				return (&net.Dialer{}).DialContext(c, network, addr)
			}
			position.Store(-1)
			return nil, errors.New("unexpected resolver order")
		}}
		// ip4 issues a single query (no racing A and AAAA dials).
		ips, err := resolver.LookupNetIP(ctx, "ip4", name)
		if n := position.Load(); err == nil && n > 1 && len(ips) > 0 && acceptable(ips[0]) {
			r.Status = "ok"
			r.Server = servers[n-1]
		}
	} else {
		ips, err := resolver.LookupNetIP(ctx, "ip", name)
		if err == nil && len(ips) > 0 && acceptable(ips[0]) {
			r.Status = "ok"
		}
	}
	r.MS = time.Since(start).Milliseconds()
	if interrupted(ctx) {
		r.Status, r.Server = "incomplete", ""
	}
	return r
}

func (r *Response) measureReserve(ctx context.Context) {
	// A byte-exact restore can reinstate the default five-second timeout. Report
	// that cost even when it exceeds the health budget; never shorten it silently.
	window := 5*(len(r.Current)-1) + 2 // one timeout per skipped server plus the final reply
	ctx, cancel := context.WithTimeout(ctx, time.Duration(max(window, r.ProbeSeconds))*time.Second)
	defer cancel()
	r.Reserve = lookup(ctx, r.Current)
	if r.Reserve.MS >= int64(r.ProbeSeconds)*1000 {
		r.Reason = "reserve_over_budget"
	}
}

func (r *Response) verify(ctx context.Context) bool {
	system, cancel := context.WithTimeout(ctx, time.Duration(r.ProbeSeconds)*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() { r.System = lookup(system, nil) })
	if len(r.Current) > 1 {
		wg.Go(func() { r.measureReserve(ctx) })
	}
	wg.Wait()
	return ctx.Err() == nil && r.System.Status == "ok" && r.System.MS < int64(r.ProbeSeconds)*1000 &&
		(r.Reserve == nil || r.Reserve.Status == "ok" && (r.Timeout == 5 || r.Reason != "reserve_over_budget"))
}
