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
	r.Degraded = false
	if len(r.Proposed) == 0 || len(r.Proposed) > 16 {
		return false
	}
	// Bound the burst and leave each query its own timeout after admission.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	slots := make(chan struct{}, 16)
	r.Checks = make([]systemapi.DNSResult, len(r.Proposed)*4)
	var wg sync.WaitGroup
	for i, ip := range r.Proposed {
		for j, network := range []string{"udp", "tcp"} {
			for k, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
				slots <- struct{}{}
				wg.Go(func() {
					r.Checks[i*4+j*2+k] = probe(ctx, ip, network, typ)
					<-slots
				})
			}
		}
	}
	wg.Wait()
	if interrupted(ctx) || r.Reorder && len(r.Proposed) < 2 {
		return false
	}
	degraded := false
	for i, c := range r.Checks {
		if c.Status == "incomplete" || c.Status == "" {
			return false
		}
		// A is mandatory for each server and transport, even when AAAA is absent.
		ok := c.Status == "ok" || c.Type == "AAAA" && c.Status == "empty"
		if ok && c.MS < int64(r.ProbeSeconds)*1000 && (c.Network != "udp" || r.Timeout <= 0 || c.MS < int64(r.Timeout)*1000) {
			continue
		}
		if !r.Reorder {
			return false
		}
		// A working third server does not justify placing a broken one second.
		if i/4 < 2 {
			r.Reason = "unsafe_priority"
			return false
		}
		degraded = true
	}
	r.Degraded = degraded
	return true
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
	// The Go resolver reads at most three nameservers, regardless of inventory size.
	servers := r.Current[:min(len(r.Current), 3)]
	if len(servers) < 2 {
		r.Reserve = nil
		return
	}
	// Preserve the real resolver timeout; bound the diagnostic, not the resolver.
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5
	}
	// Allow a full 30s primary timeout plus the same 2s reply window as preflight.
	window := min(30, timeout*(len(servers)-1)) + 2
	ctx, cancel := context.WithTimeout(ctx, time.Duration(max(window, r.ProbeSeconds))*time.Second)
	defer cancel()
	r.Reserve = lookup(ctx, servers)
	if r.Reserve.MS >= int64(r.ProbeSeconds)*1000 {
		r.Reason = "reserve_over_budget"
	}
}

func (r *Response) verifyTrial(ctx context.Context, nodes NodeCheck, expected int) bool {
	if len(r.Current) == 0 || r.Reorder && len(r.Current) < 2 {
		return false
	}
	system, cancel := context.WithTimeout(ctx, time.Duration(r.ProbeSeconds)*time.Second)
	r.System = lookup(system, nil)
	cancel()
	if interrupted(ctx) || r.System.Status != "ok" || r.System.MS >= int64(r.ProbeSeconds)*1000 {
		return false
	}
	// Let Go reload resolv.conf before starting independent route and reserve probes.
	var wg sync.WaitGroup
	if len(r.Current) > 1 {
		wg.Go(func() { r.measureReserve(ctx) })
	}
	nodesOK := r.checkNodes(ctx, nodes, expected, false)
	wg.Wait()
	if !nodesOK {
		r.Reason = "nodes_unverified"
		return false
	}
	if interrupted(ctx) {
		return false
	}
	if len(r.Current) == 1 {
		return true // exact restore of a single-server file
	}
	if r.Reserve == nil || r.Reserve.Status != "ok" {
		return false
	}
	if r.Reorder {
		// Report a working third in diagnostics, not as evidence for the second.
		return r.Reserve.Server == r.Current[1]
	}
	return r.Timeout == 5 || r.Reason != "reserve_over_budget"
}
