package nodesapi

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAddressInventoryAndDoctor(t *testing.T) {
	raw := `192.0.2.1 30000 192.0.2.2 22
[{"addr_info":[{"scope":"global","local":"fd00::1"},{"scope":"global","local":"fe80::1"},{"scope":"global","local":"2001:db8::3","temporary":true},{"scope":"global","local":"2001:db8::4","tentative":true},{"scope":"global","local":"2001:db8::5"},{"scope":"global","local":"192.0.2.2"}]}]`
	v4, v6, known := nodeIPs(raw)
	if !known || v4.String() != "192.0.2.2" || v6.String() != "2001:db8::5" {
		t.Fatal(v4, v6, known)
	}
	if _, _, ok := nodeIPs("error"); ok {
		t.Fatal("malformed inventory treated as missing addresses")
	}
	source := func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("2001:db8::1"), nil }
	path := makePath(v6, true, true, source)
	if path.State != "ready" {
		t.Fatal(path)
	}
	paths := NodePaths{IPv4: AddressPath{State: "ready"}, IPv6: path}
	if len(selectedFamilies("both", paths)) != 2 {
		t.Fatal("dual stack")
	}
	for _, missing := range []AddressPath{makePath(v6, true, false, source), makePath(netip.Addr{}, true, true, source)} {
		p := NodePaths{IPv4: paths.IPv4, IPv6: missing}
		if strings.Join(selectedFamilies("both", p), ",") != "ipv4" {
			t.Fatal(p)
		}
		if status, _ := p.DoctorSummary(); status != "ok" {
			t.Fatal("optional IPv6 must not create warning")
		}
	}
	noRoute := makePath(v6, true, true, func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, errors.New("no route") })
	if noRoute.State != "unavailable" {
		t.Fatal(noRoute)
	}
	now := time.Now()
	rep := SurveyReport{Done: true, Isolated: true, Paths: paths, FinishedAt: now.Unix(), Results: []SurveyResult{{Transport: "ws-tls", Family: "ipv4", OK: true, DownloadMbps: 10}, {Transport: "ws-tls", Family: "ipv6", OK: true, DownloadMbps: 20}}}
	if bestMeasurement(rep.Results).Family != "ipv6" {
		t.Fatal("same protocol on two families")
	}
	paths.recent(rep, now.Add(time.Hour))
	if paths.IPv6.State != "ready" {
		t.Fatal("stale report")
	}
	paths.IPv4.Node = "changed"
	paths.recent(rep, now)
	if paths.IPv6.State != "verified" || paths.IPv4.State != "ready" {
		t.Fatal(paths)
	}
}
