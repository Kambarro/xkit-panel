package systemapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/miekg/dns"
)

// ResolverChecks describes direct measurements from the OS, not the live Xray process.
type ResolverChecks struct {
	CheckedAt int64       `json:"checked_at"`
	Name      string      `json:"name"`
	Checks    []DNSResult `json:"checks"`
	Omitted   int         `json:"omitted"`
}

// CheckXrayResolvers accepts the local file, not client-supplied resolver URLs.
func CheckXrayResolvers(ctx context.Context, raw []byte) (ResolverChecks, error) {
	var file struct {
		DNS struct{ Servers []json.RawMessage }
	}
	report := ResolverChecks{CheckedAt: time.Now().Unix(), Name: checkName, Checks: []DNSResult{}}
	if json.Unmarshal(raw, &file) != nil || len(file.DNS.Servers) == 0 {
		return report, errors.New("no configured resolvers")
	}
	var probes []resolverProbe
	for i, entry := range file.DNS.Servers {
		var addr string
		if i >= 3 || json.Unmarshal(entry, &addr) != nil {
			report.Omitted++
			continue
		}
		targets := resolverTargets(addr)
		if len(targets) == 0 {
			report.Omitted++
			continue
		}
		probes = append(probes, targets...)
	}
	report.Checks = make([]DNSResult, len(probes)*2)
	var wg sync.WaitGroup
	for i, p := range probes {
		for j, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
			wg.Go(func() { report.Checks[2*i+j] = p.check(ctx, typ) })
		}
	}
	wg.Wait()
	return report, nil
}

type resolverProbe struct {
	network, host, ip string
}

// Only use a known bootstrap or a literal IP. Never send custom paths,
// credentials, ports or query strings discovered in the Xray file.
func resolverTargets(addr string) []resolverProbe {
	host := addr
	network := ""
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil || u.Hostname() == "" {
			return nil
		}
		host = u.Hostname()
		switch addr {
		case "https://" + u.Host + "/dns-query":
			network = "doh"
		case "tls://" + u.Host:
			network = "dot"
		case "tcp://" + u.Host:
			network = "tcp"
		default:
			return nil
		}
		if u.Host != host && u.Host != "["+host+"]" {
			return nil
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if network != "doh" && network != "dot" {
			return nil
		}
		ip, err = netip.ParseAddr(routing.DNSBootstrapIP(addr))
	}
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Is4In6() || ip.Zone() != "" {
		return nil
	}
	if network == "" {
		return []resolverProbe{{"udp", host, ip.String()}, {"tcp", host, ip.String()}}
	}
	if network != "tcp" && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
		return nil
	}
	return []resolverProbe{{network, host, ip.String()}}
}

func (p resolverProbe) check(parent context.Context, typ uint16) DNSResult {
	if p.network == "udp" || p.network == "tcp" {
		return directDNS(parent, p.ip, p.network, typ)
	}
	r := DNSResult{Server: p.host, Network: p.network, Type: dns.TypeToString[typ]}
	if dnsInterrupted(parent) {
		r.Status = "incomplete"
		return r
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	q := new(dns.Msg).SetQuestion(checkName, typ)
	port := "443"
	if p.network == "dot" {
		port = "853"
	}
	start := time.Now()
	reply, err := p.secureQuery(ctx, q, net.JoinHostPort(p.ip, port), nil)
	r.MS = time.Since(start).Milliseconds()
	var cert *tls.CertificateVerificationError
	switch {
	case dnsInterrupted(parent):
		r.Status = "incomplete"
	case errors.As(err, &cert):
		r.Status = "tls_failed"
	case err != nil:
		r.Status = dnsFailure(err)
	default:
		r.Status, r.Answers = answerStatus(reply, q.Question[0])
	}
	return r
}

func (p resolverProbe) secureQuery(ctx context.Context, q *dns.Msg, endpoint string, roots *x509.CertPool) (*dns.Msg, error) {
	cfg := &tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	if p.network == "dot" {
		c := dns.Client{Net: "tcp-tls", TLSConfig: cfg, Timeout: 3 * time.Second}
		conn, err := c.DialContext(ctx, endpoint)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		answer, _, err := c.ExchangeWithConnContext(ctx, q, conn)
		return answer, err
	}
	// No proxy or redirects: the reported resolver must be the one contacted.
	t := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", endpoint)
	}}
	defer t.CloseIdleConnections()
	raw, err := q.Pack()
	if err != nil {
		return nil, err
	}
	dest := url.URL{Scheme: "https", Host: net.JoinHostPort(p.host, "443"), Path: "/dns-query"}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	res, err := t.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || media != "application/dns-message" {
		return nil, errors.New("unexpected DoH response")
	}
	wire, err := io.ReadAll(io.LimitReader(res.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	msg := new(dns.Msg)
	if len(wire) > dns.MaxMsgSize || msg.Unpack(wire) != nil || msg.Id != q.Id {
		return nil, errors.New("invalid DoH response")
	}
	return msg, nil
}
