package nodesapi

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

type TransportPlan struct {
	ID            string           `json:"id"`
	Transport     tunnel.Transport `json:"transport"`
	OriginalPort  int              `json:"original_port"`
	Port          int              `json:"port"`
	Applicable    bool             `json:"applicable"`
	Conflict      bool             `json:"conflict"`
	SuggestedPort int              `json:"suggested_port"`
	Shared443     bool             `json:"shared_443"`
	Revision      string           `json:"revision"`
	Reason        string           `json:"reason"`
}

//go:embed transport_switch.py
var switchWorker string

type switchInventory struct {
	Connection, Digest, Page, Rules, Config, Inbound string
	Busy                                             []int
	TLS                                              bool
}

type switchState struct {
	n        camoTarget
	ip       netip.Addr
	src      string
	master   []byte
	good     string
	mtu      int
	sni      string
	site     bool
	inv      switchInventory
	previous map[string]any
	uuid     string
}

func (s *switchState) command(ctx context.Context, action string, tr tunnel.Transport) *exec.Cmd {
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	fw, _, _ := strings.Cut(nodeUFWProgram, "if __name__ == '__main__':")
	program := web + migrationWorker + "\nfw = {}\nexec(" + strconv.Quote(fw) + ",fw)\n" + switchWorker
	args := []string{action, tr.PortProtocol(), s.sni, "-", "443"}
	if s.site {
		args[3] = strings.ToLower(s.n.host)
	}
	if s.n.sharedSite() {
		args[4] = "8443"
	}
	for i := range args {
		args[i] = ShellQuote(args[i])
	}
	return s.n.command(ctx, s.ip, "python3 -I -c "+ShellQuote(program)+" "+strings.Join(args, " "))
}

func (s switchState) checkPage(ctx context.Context) error {
	if !s.site {
		return nil
	}
	if !siteDigest.MatchString(s.inv.Page) || verifyCamoHTTPS(ctx, strings.ToLower(s.n.host), net.JoinHostPort(s.ip.String(), "443"), s.inv.Page, nil) != nil {
		return errors.New("не подтверждены HTTPS, сертификат и содержимое CAMO")
	}
	return nil
}

func (a *API) inspectSwitch(ctx context.Context, p *TransportPlan) (*switchState, error) {
	n, err := a.camoNode(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	p.OriginalPort = n.port
	if p.Port == 0 {
		p.Port = n.port
	}
	old := n.port
	if usesUDP(n.transport) {
		old = 0
	}
	guard := a.protectWebPorts(n.id, n.host, old, p.Port, p.Transport)
	tcp := p.Transport.PortProtocol() == "tcp"
	p.Conflict = guard != nil || p.Port == n.ssh
	if n.sharedSite() && guard != nil {
		return nil, guard
	}
	if err = a.CheckTransportChange(n.id); err != nil {
		return nil, err
	}
	good, pending, err := a.siteIntent(ctx, n.id)
	if err != nil || pending.ID != "" {
		return nil, errSitePending
	}
	var awg bool
	if a.Store.DB().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM awg_cascades WHERE node_id=? AND enabled=1)", n.id).Scan(&awg) != nil || awg || n.transport == "awg" {
		return nil, errors.New("сначала отключите каскад AWG")
	}
	var tc struct {
		SNI, UUID, SiteName, PrivateKey string
		SiteManaged                     bool
	}
	if json.Unmarshal([]byte(n.config), &tc) != nil || tc.UUID == "" || tc.SiteName != "" && !strings.EqualFold(tc.SiteName, n.host) {
		return nil, errors.New("не подтверждены настройки туннеля")
	}
	if tc.SNI == "" {
		tc.SNI = n.host
	}
	if !camoDomainOK(tc.SNI) && realityNetwork(string(p.Transport)) == "" {
		return nil, errors.New("нужен ранее настроенный домен с сертификатом")
	}
	s := &switchState{n: n, good: good, mtu: a.Store.NodeMTU(n.id), sni: tc.SNI, site: tc.SiteManaged || tc.SiteName != ""}
	if s.site {
		if err = n.eligible(); err != nil {
			return nil, err
		}
	}
	// Do not trigger the legacy unpinned private-key fallback from a preview.
	if realityNetwork(n.transport) != "" && tc.PrivateKey == "" {
		return nil, errors.New("не подтверждены ключи текущего туннеля")
	}
	prior := a.paramsFromCfg(n.transport, n.host, n.port, n.config)
	prior.MTU = s.mtu
	s.uuid = prior.UUID
	s.previous, err = prior.NodeInbound()
	if err != nil || s.uuid == "" {
		return nil, errors.New("не подтверждён исходный туннель")
	}
	expected, _ := prior.MasterOutbound(n.id)
	s.master, err = a.masterSnapshot()
	ob, e := tunnel.ReadMasterOutbound(s.master, n.id)
	ep, _ := ob["settings"].(map[string]any)
	if err != nil || e != nil || ep["address"] != n.host || ep["port"] != float64(n.port) || !sameJSON(ob, expected) {
		return nil, errors.New("исходящий туннель мастера не совпадает с нодой")
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", n.host)
	if e != nil || len(ips) != 1 || !ips[0].IsGlobalUnicast() || ips[0].Zone() != "" {
		return nil, errors.New("для смены нужен однозначный адрес ноды")
	}
	s.ip = ips[0].Unmap()
	out, e := s.command(ctx, "plan", p.Transport).Output()
	inv := &s.inv
	if e != nil || json.Unmarshal(out, inv) != nil || !siteDigest.MatchString(inv.Digest) || !siteDigest.MatchString(inv.Config) || inv.Busy == nil {
		return nil, errors.New("не удалось проверить порты, Xray, UFW и сайт ноды")
	}
	src, dst, ok := sshEndpoints(inv.Connection, n.ssh)
	if !ok || dst != s.ip.String() {
		return nil, errors.New("адреса подключения не подтверждены")
	}
	s.src = src
	inbound, _ := json.Marshal(s.previous)
	if siteHash(inbound) != inv.Inbound {
		return nil, errors.New("настройки входящего туннеля отличаются от сохранённых")
	}

	if err = s.checkPage(ctx); err != nil {
		return nil, err
	}
	if !inv.TLS && realityNetwork(string(p.Transport)) == "" {
		return nil, errors.New("нет действующего сертификата выбранного домена")
	}
	if s.site && inv.Rules != "" && nodeRule(strings.Split(inv.Rules, "\n"), s.ip, "", 443, "tcp", false) != "ALLOW" {
		return nil, errors.New("UFW: не подтверждён доступ к HTTPS")
	}
	available := func(port int) bool {
		if port == n.ssh || port == 80 || tcp && port == 443 && camoDomainOK(n.host) && old != 443 || slices.Contains(inv.Busy, port) {
			return false
		}
		_, ok := s.access(port, p.Transport)
		return ok
	}
	p.Applicable = guard == nil && available(p.Port)
	p.Conflict = !p.Applicable
	if p.Conflict {
		p.Reason = "порт занят или защищён правилами доступа; выберите свободный порт"
		if guard != nil {
			p.Reason = guard.Error()
		}
		for port := 8443; port <= 8475; port++ {
			if port != p.Port && available(port) && a.protectWebPorts(n.id, n.host, old, port, p.Transport) == nil {
				p.SuggestedPort = port
				break
			}
		}
		p.Shared443 = p.Port == 443 && realityNetwork(string(p.Transport)) != "" && s.site && !n.sharedSite() && n.ssh != 8443 && !strings.EqualFold(n.host, "cloudflare-dns.com") && !slices.Contains(inv.Busy, 8443) && old != 8443
	}
	rev, _ := json.Marshal([]any{n.id, n.host, n.ssh, n.transport, n.port, n.config, good, s.mtu, ob, s.ip, src, inv.Digest, p.Transport, p.Port, p.Applicable, p.Shared443})
	p.Revision = siteHash(rev)
	return s, nil
}

// Never override an administrative denial, profile or broad grant. A missing
// rule may only become a single source/destination pair, not a public ALLOW.
func (s *switchState) access(port int, tr tunnel.Transport) (add, ok bool) {
	if s.inv.Rules == "" || s.site && port == 443 && tr.PortProtocol() == "tcp" {
		return false, true
	}
	lines := strings.Split(s.inv.Rules, "\n")
	for _, line := range lines {
		text, _, _ := strings.Cut(line, "#")
		f := strings.Fields(text)
		if !slices.Contains(f, "IN") {
			switch strings.Join(f, " ") {
			case "", "Status: active", "To Action From", "-- ------ ----":
				continue
			}
			if strings.HasPrefix(line, "Logging:") || strings.HasPrefix(line, "New profiles:") || ufwPolicy.MatchString(line) || slices.Contains(f, "OUT") || slices.Contains(f, "FWD") {
				continue
			}
			return false, false
		}
		f = slices.DeleteFunc(f, func(v string) bool { return v == "(v6)" })
		i := slices.Index(f, "IN")
		if i < 2 || i+2 != len(f) {
			return false, false
		}
		match, known := portCovered(f[i-2], port, tr.PortProtocol())
		if !known {
			return false, false
		}
		if !match {
			continue
		}
		if len(f) != 5 || f[0] != s.ip.String() || f[2] != "ALLOW" || f[4] != s.src || f[1] != fmt.Sprintf("%d/%s", port, tr.PortProtocol()) {
			return false, false
		}
		ok = true
	}
	return !ok, true
}

func (a *API) PlanTransport(parent context.Context, id string, tr tunnel.Transport, port int) TransportPlan {
	p := TransportPlan{ID: id, Transport: tr, Port: port}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	if _, err := a.inspectSwitch(ctx, &p); err != nil {
		p.Reason = err.Error()
	}
	return p
}
