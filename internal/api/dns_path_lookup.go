package api

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Observe the Go resolver's own exchange. Never send node names to a list of
// diagnostic servers, bypass a local stub, or invent a TTL for a hosts hit.
type dnsPathWire struct {
	net.Conn
	tcp               bool
	request, response []byte
	seen              chan<- *dns.Msg
}

func (c *dnsPathWire) Write(p []byte) (int, error) {
	c.request = append(c.request, p...)
	return c.Conn.Write(p)
}

func (c *dnsPathWire) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		return n, err
	}
	q, reply := c.request, p[:n]
	if c.tcp {
		c.response = append(c.response, reply...)
		if len(q) < 2 || len(c.response) < 2 || int(binary.BigEndian.Uint16(c.response))+2 != len(c.response) {
			return n, nil
		}
		q, reply = q[2:], c.response[2:]
	}
	var m dns.Msg
	if len(q) >= 2 && m.Unpack(reply) == nil && m.Id == binary.BigEndian.Uint16(q) && m.Response && m.Opcode == dns.OpcodeQuery && !m.Truncated && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError) {
		select {
		case c.seen <- &m:
		default:
		}
	}
	return n, nil
}

type dnsPathPacketIO interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
}

func resolveDNSPath(ctx context.Context, host, family string) map[string]time.Time {
	network, typ := "ip4", uint16(dns.TypeA)
	if family == "ipv6" {
		network, typ = "ip6", dns.TypeAAAA
	}
	seen := make(chan *dns.Msg, 1)
	r := net.Resolver{PreferGo: true, Dial: func(c context.Context, network, addr string) (net.Conn, error) {
		conn, e := (&net.Dialer{}).DialContext(c, network, addr)
		if e != nil {
			return nil, e
		}
		wire := &dnsPathWire{Conn: conn, tcp: network == "tcp", seen: seen}
		// net.Resolver distinguishes datagrams by the PacketConn interface.
		if packet, ok := conn.(net.PacketConn); ok {
			return struct {
				*dnsPathWire
				dnsPathPacketIO
			}{wire, packet}, nil
		}
		return wire, nil
	}}
	start := time.Now()
	name := dns.Fqdn(host)
	ips, err := r.LookupNetIP(ctx, network, name)
	if ctx.Err() != nil {
		return nil
	}
	select {
	case m := <-seen:
		if len(m.Question) != 1 || m.Question[0].Qclass != dns.ClassINET || m.Question[0].Qtype != typ || !strings.EqualFold(m.Question[0].Name, name) {
			return nil
		}
		var de *net.DNSError
		if m.Rcode == dns.RcodeNameError || errors.As(err, &de) && de.IsNotFound {
			return map[string]time.Time{}
		}
		if err != nil {
			return nil
		}
		return dnsPathAnswers(m, ips, start)
	default:
		return nil
	}
}

// Trust only addresses from the question's chain that the resolver also
// returned. The shortest TTL in the RRset or any alias limits the whole set.
func dnsPathAnswers(m *dns.Msg, ips []netip.Addr, start time.Time) map[string]time.Time {
	q := m.Question[0]
	name := q.Name
	ttl := uint32(300)
	for range 10 {
		next := ""
		var matches []netip.Addr
		for _, rr := range m.Answer {
			h := rr.Header()
			if h.Class != dns.ClassINET || !strings.EqualFold(h.Name, name) {
				continue
			}
			if alias, ok := rr.(*dns.CNAME); ok {
				if next != "" {
					return nil
				}
				next = alias.Target
			} else if h.Rrtype == q.Qtype {
				var ip netip.Addr
				switch a := rr.(type) {
				case *dns.A:
					ip, _ = netip.AddrFromSlice(a.A)
					ip = ip.Unmap()
				case *dns.AAAA:
					ip, _ = netip.AddrFromSlice(a.AAAA)
				}
				if ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.Is4In6() && slices.Contains(ips, ip) {
					matches = append(matches, ip)
				}
			} else {
				continue
			}
			// RFC 2181: a set high bit is zero, not a huge lease.
			if h.Ttl > 1<<31-1 {
				ttl = 0
			}
			if h.Ttl < ttl {
				ttl = h.Ttl
			}
		}
		if next == "" {
			out := make(map[string]time.Time)
			for _, ip := range matches {
				out[ip.String()] = start.Add(time.Duration(ttl) * time.Second)
			}
			return out
		}
		if len(matches) > 0 {
			return nil
		}
		name = next
	}
	return nil
}
