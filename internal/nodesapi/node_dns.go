package nodesapi

import (
	"context"
	_ "embed"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

//go:embed node_dns.py
var nodeDNSPython string

type NodeDNSReport struct {
	systemapi.DNSReport
	XrayDisk    []string              `json:"xray_disk"`
	XrayChecks  []systemapi.DNSResult `json:"xray_checks"`
	XrayLimited bool                  `json:"xray_limited"`
}

var ErrNodeDNSUnavailable = errors.New("не удалось получить проверку DNS с ноды")

// Pin known names to their bootstrap IPs. The probe checks the TLS identity
// separately and reports the numeric transport peer, not the bootstrap name.
var nodeDNSProviders = func() map[string]string {
	m := map[string]string{}
	for _, host := range []string{"dns.google", "one.one.one.one", "cloudflare-dns.com", "dns.adguard-dns.com", "common.dot.dns.yandex.net", "dns.yandex.ru"} {
		if ip := routing.DNSBootstrapIP("https://" + host + "/dns-query"); ip != "" {
			m[host], m[ip] = ip, ip
		}
	}
	m["dns.quad9.net"] = "9.9.9.9"
	for _, ip := range []string{"9.9.9.9", "149.112.112.112", "8.8.4.4", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9"} {
		m[ip] = ip
	}
	return m
}()

// CheckNodeDNS is a manual measurement, not a health probe. DoctorCommand pins
// the enabled ID, host and SSH port at start and sends the script on stdin.
func (a *API) CheckNodeDNS(ctx context.Context, n store.Node) (NodeDNSReport, error) {
	if a == nil || a.Store == nil || !n.Enabled || ctx.Err() != nil {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 27*time.Second)
	defer cancel()
	providers, err := json.Marshal(nodeDNSProviders)
	if err != nil {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	script := `unset SSLKEYLOGFILE
exec /usr/bin/timeout -k 1 13 /usr/bin/python3 -ISB - <<'XKIT_DNS'
PROVIDERS = ` + string(providers) + "\n" + nodeDNSPython + "\nXKIT_DNS\n"
	out, err := a.DoctorCommand(ctx, n, script)
	if err != nil || ctx.Err() != nil {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	return parseNodeDNS(out)
}

func invalidNodeDNSIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast()
}

type nodeDNSProbe struct {
	Server  string `json:"server"`
	Network string `json:"network"`
	Type    string `json:"type"`
	Status  string `json:"status"`
	MS      *int64 `json:"ms"`
	Packet  []byte `json:"packet"`
}

// A socket connection, a TLS handshake, or an unrelated RR is not a DNS answer.
func nodeDNSAnswer(packet []byte, typ uint16) (string, []string) {
	var m dns.Msg
	if len(packet) > 4096 || m.Unpack(packet) != nil || !m.Response || m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 {
		return "invalid", nil
	}
	q := m.Question[0]
	if q.Qclass != dns.ClassINET || q.Qtype != typ || !strings.EqualFold(q.Name, "example.com.") {
		return "invalid", nil
	}
	if m.Truncated {
		return "truncated", nil
	}
	if m.Rcode != dns.RcodeSuccess {
		if code := dns.RcodeToString[m.Rcode]; code != "" {
			return code, nil
		}
		return "error", nil
	}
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
				if typ == dns.TypeA && len(r.A) == 4 {
					ips = append(ips, r.A.String())
				}
			case *dns.AAAA:
				if typ == dns.TypeAAAA && len(r.AAAA) == 16 {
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

func nodeDNSResults(rows []nodeDNSProbe, disk []string) ([]systemapi.DNSResult, error) {
	out := make([]systemapi.DNSResult, len(rows))
	for i, p := range rows {
		if invalidNodeDNSIP(p.Server) || p.MS == nil || *p.MS < 0 || *p.MS > 14000 || p.Type != []string{"A", "AAAA"}[i%2] {
			return nil, ErrNodeDNSUnavailable
		}
		if i%2 == 1 && (p.Server != rows[i-1].Server || p.Network != rows[i-1].Network) {
			return nil, ErrNodeDNSUnavailable
		}
		switch p.Network {
		case "udp", "tcp":
			if disk == nil && (p.Network != []string{"udp", "tcp"}[i%4/2] || p.Server != rows[i-i%4].Server) {
				return nil, ErrNodeDNSUnavailable
			}
			if disk != nil && !slices.Contains(disk, p.Server) {
				return nil, ErrNodeDNSUnavailable
			}
		case "doh", "dot":
			if !slices.ContainsFunc(disk, func(host string) bool { return nodeDNSProviders[host] == p.Server }) {
				return nil, ErrNodeDNSUnavailable
			}
		default:
			return nil, ErrNodeDNSUnavailable
		}
		r := systemapi.DNSResult{Server: p.Server, Network: p.Network, Type: p.Type, MS: *p.MS, Status: p.Status}
		switch p.Status {
		case "":
			if len(p.Packet) == 0 {
				return nil, ErrNodeDNSUnavailable
			}
			r.Status, r.Answers = nodeDNSAnswer(p.Packet, dns.StringToType[p.Type])
		case "no_route", "error", "refused", "timeout", "invalid", "tls":
			if p.Packet != nil || p.Status == "tls" && p.Network != "doh" && p.Network != "dot" {
				return nil, ErrNodeDNSUnavailable
			}
		default:
			return nil, ErrNodeDNSUnavailable
		}
		out[i] = r
	}
	return out, nil
}

func parseNodeDNS(out string) (NodeDNSReport, error) {
	var data struct {
		CheckedAt int64 `json:"checked_at"`
		System    struct {
			Status  string   `json:"status"`
			MS      *int64   `json:"ms"`
			Answers []string `json:"answers"`
		} `json:"system"`
		Checks      []nodeDNSProbe `json:"checks"`
		Limited     *bool          `json:"limited"`
		Stub        *bool          `json:"stub"`
		Upstream    []string       `json:"upstream"`
		XrayChecks  []nodeDNSProbe `json:"xray_checks"`
		XrayDisk    []string       `json:"xray_disk"`
		XrayLimited *bool          `json:"xray_limited"`
	}
	if len(out) > 256<<10 || json.Unmarshal([]byte(out), &data, json.RejectUnknownMembers(true)) != nil || data.CheckedAt <= 0 {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	s := data.System
	if s.MS == nil || *s.MS < 0 || *s.MS > 14000 || len(s.Answers) > 32 || (s.Status == "ok") != (len(s.Answers) > 0) {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	for _, answer := range s.Answers {
		if ip, err := netip.ParseAddr(answer); err != nil || ip.Zone() != "" {
			return NodeDNSReport{}, ErrNodeDNSUnavailable
		}
	}
	switch s.Status {
	case "ok", "empty", "no_route", "error", "refused", "timeout", "not_found":
	default:
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	if data.Limited == nil || data.Stub == nil || data.XrayLimited == nil || data.Checks == nil || data.XrayChecks == nil || data.XrayDisk == nil {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	if len(data.Checks) > 12 || len(data.Checks)%4 != 0 || len(data.Checks) == 0 && !*data.Limited || len(data.Upstream) > 3 || slices.ContainsFunc(data.Upstream, invalidNodeDNSIP) {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	stub := slices.ContainsFunc(data.Checks, func(p nodeDNSProbe) bool { return p.Server == "127.0.0.53" || p.Server == "127.0.0.54" })
	if *data.Stub != stub || !stub && len(data.Upstream) > 0 {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	if len(data.XrayDisk) > 6 || len(data.XrayChecks) > 4*len(data.XrayDisk) || len(data.XrayChecks)%2 != 0 ||
		!*data.XrayLimited && (len(data.XrayDisk) == 0 || len(data.XrayChecks) < 2*len(data.XrayDisk)) {
		return NodeDNSReport{}, ErrNodeDNSUnavailable
	}
	for _, host := range data.XrayDisk {
		if !camoDomainOK(host) && invalidNodeDNSIP(host) {
			return NodeDNSReport{}, ErrNodeDNSUnavailable
		}
	}
	checks, err := nodeDNSResults(data.Checks, nil)
	if err != nil {
		return NodeDNSReport{}, err
	}
	xr, err := nodeDNSResults(data.XrayChecks, data.XrayDisk)
	if err != nil {
		return NodeDNSReport{}, err
	}
	report := systemapi.DNSReport{
		Name: "example.com.", CheckedAt: data.CheckedAt,
		System:  systemapi.DNSResult{Status: s.Status, MS: *s.MS, Answers: s.Answers},
		Limited: *data.Limited, Stub: stub, Upstream: data.Upstream, Checks: checks,
	}
	return NodeDNSReport{DNSReport: report, XrayDisk: data.XrayDisk, XrayChecks: xr, XrayLimited: *data.XrayLimited}, nil
}
