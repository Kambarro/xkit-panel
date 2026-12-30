package api

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/kambarro/xkit-panel/internal/systemapi"
)

const defaultCascadeDNS = "1.1.1.1"

var errAWGProbeDNS = errors.New("AWG: не удалось разрешить контрольное имя")
var errAWGDNSUnavailable = errors.New("каскад AWG занят или не запущен")

// Stop holds pathMu before closing the device. Never hold the registry lock
// while waiting for DNS, and discard results from a detached peer.
func lockAWGDNS(id string) (*awgCascade, error) {
	cascadesMu.Lock()
	defer cascadesMu.Unlock()
	c := cascades[id]
	if c == nil || c.nodeID != id || !c.pathMu.TryLock() {
		return nil, errAWGDNSUnavailable
	}
	if !c.running || c.client == nil || !c.client.Running() {
		c.pathMu.Unlock()
		return nil, errAWGDNSUnavailable
	}
	return c, nil
}

func (c *awgCascade) dnsAttached() bool {
	cascadesMu.Lock()
	defer cascadesMu.Unlock()
	return cascades[c.nodeID] == c && c.client.Running()
}

func (s *Server) checkAWGDNS(ctx context.Context, id string) (systemapi.DNSReport, error) {
	c, err := lockAWGDNS(id)
	if err != nil {
		return systemapi.DNSReport{}, err
	}
	defer c.pathMu.Unlock()
	r := systemapi.CheckDNSWithDial(ctx, c.activeDNS(), c.client.DialContext, c.lookupAWG)
	if !c.dnsAttached() {
		return systemapi.DNSReport{}, errAWGDNSUnavailable
	}
	return r, nil
}

func (s *Server) savedAWGDNS(id string) ([]string, error) {
	servers, _, err := s.store.AWGDNSReceipt(id)
	if err != nil {
		return nil, errors.New("не удалось прочитать политику DNS каскада AWG")
	}
	return servers, validateAWGDNS(servers)
}

// Only the inner IPv4 route is installed, even for an IPv6 outer peer.
func validateAWGDNS(servers []string) error {
	if len(servers) > 3 {
		return errors.New("AWG: не более трёх DNS")
	}
	for i, v := range servers {
		if !awgDNSAddress(v) || slices.Contains(servers[:i], v) {
			return errors.New("AWG: нужны разные внешние IPv4-адреса DNS без порта и URL")
		}
	}
	return nil
}

var awgSharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// A syntactically valid reply pointing example.com at a local sinkhole is
// reportable by diagnostics but does not establish a working public lookup.
func awgDNSAddress(v string) bool {
	ip, err := netip.ParseAddr(v)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		ip.As4()[0] != 0 && ip.As4()[0] < 240 && !awgSharedSpace.Contains(ip)
}

func (c *awgCascade) activeDNS() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.dnsServers) == 0 {
		return []string{defaultCascadeDNS}
	}
	return slices.Clone(c.dnsServers)
}

func (s *Server) currentAWGDNS(id string) ([]string, error) {
	c, err := lockAWGDNS(id)
	if err != nil {
		return nil, err
	}
	defer c.pathMu.Unlock()
	return c.activeDNS(), nil
}

// Only publish immutable snapshots. A connection already resolving a name
// finishes with its original list; open streams and peer settings are untouched.
func (c *awgCascade) installDNS(servers []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dnsServers = slices.Clone(servers)
}

// Keep the agent package identical to MAIN. Both data and probes resolve
// through the active peer; the shared client only sees numeric targets.
func (c *awgCascade) lookupAWG(ctx context.Context, host string) ([]string, error) {
	if !c.client.Running() {
		return nil, errAWGDNSUnavailable
	}
	return systemapi.LookupIPv4WithDial(ctx, host, c.activeDNS(), c.client.DialContext)
}

func (c *awgCascade) dialAWG(ctx context.Context, network, addr string, probe bool) (net.Conn, error) {
	if !c.client.Running() {
		return nil, errAWGDNSUnavailable
	}
	if _, err := netip.ParseAddrPort(addr); err == nil {
		return c.client.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	lookup := ctx
	if probe {
		end, ok := ctx.Deadline()
		if !ok || ctx.Err() != nil {
			return nil, context.Canceled
		}
		// Leave time for the SOCKS reply and the numeric control probe.
		var cancel context.CancelFunc
		lookup, cancel = context.WithTimeout(ctx, time.Until(end)*9/10)
		defer cancel()
	}
	ips, err := c.lookupAWG(lookup, host)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if probe && (err != nil || len(ips) == 0) {
		return nil, errAWGProbeDNS
	}
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		a, parseErr := netip.ParseAddr(ip)
		if parseErr != nil || !a.Is4() {
			continue
		}
		var conn net.Conn
		conn, err = c.client.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil || ctx.Err() != nil {
			return conn, err
		}
	}
	if err == nil {
		err = errors.New("AWG: нет IPv4-адреса")
	}
	return nil, err
}

// A partially started or replaced client must not inherit another peer's policy.
func (s *Server) matchesAWGDNS(ctx context.Context, c *awgCascade) bool {
	if !c.dnsAttached() || c.masterPub == "" || c.nodePub == "" {
		return false
	}
	var ok bool
	err := s.store.DB().QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM awg_cascades a JOIN nodes n ON n.id=a.node_id
		WHERE a.node_id=? AND a.enabled=1 AND n.enabled=1 AND n.health<>'provisioning'
		AND a.port=? AND a.master_pub=? AND a.node_pub=?)`, c.nodeID, c.nodePort, c.masterPub, c.nodePub).Scan(&ok)
	return err == nil && ok
}

func (s *Server) preflightAWGDNS(ctx context.Context, c *awgCascade, servers []string) error {
	if !s.matchesAWGDNS(ctx, c) {
		return errAWGDNSUnavailable
	}
	targets := servers
	if len(targets) == 0 {
		targets = []string{defaultCascadeDNS}
	}
	for _, server := range targets {
		ips, err := systemapi.LookupIPv4WithDial(ctx, "example.com.", []string{server}, c.client.DialContext)
		if err != nil || !slices.ContainsFunc(ips, awgDNSAddress) {
			return errors.New("AWG: DNS не подтвердил IPv4-ответ через туннель")
		}
	}
	if ctx.Err() != nil || !s.matchesAWGDNS(ctx, c) {
		return errAWGDNSUnavailable
	}
	return nil
}

// Only the owner change flow can propose targets. Read-only diagnostics use
// checkAWGDNS and never take an address or port from the request.
func (s *Server) previewAWGDNS(ctx context.Context, id string, servers []string) ([]string, error) {
	if err := validateAWGDNS(servers); err != nil {
		return nil, err
	}
	c, err := lockAWGDNS(id)
	if err != nil {
		return nil, err
	}
	defer c.pathMu.Unlock()
	if err := s.preflightAWGDNS(ctx, c, servers); err != nil {
		return nil, err
	}
	return c.activeDNS(), nil
}

func (s *Server) applyAWGDNS(ctx context.Context, id string, servers []string) error {
	return s.applyAWGDNSWithCommit(ctx, id, nil, servers, nil)
}

// Keep the old durable policy until the new in-memory resolver passes a cold
// lookup. On process loss the next start loads only the last committed policy.
func (s *Server) applyAWGDNSWithCommit(ctx context.Context, id string, expected, servers []string, commit func() error) error {
	if err := validateAWGDNS(servers); err != nil {
		return err
	}
	release := s.reserveSurvey(id)
	if release == nil {
		return errAWGDNSUnavailable
	}
	defer release()
	unlock, err := s.nodesAPI().LockNodeChange(id)
	if err != nil {
		return errAWGDNSUnavailable
	}
	defer unlock()
	c, err := lockAWGDNS(id)
	if err != nil {
		return err
	}
	defer c.pathMu.Unlock()
	gate := &s.pathSlot(id).agentMu
	if !gate.TryLock() {
		return errAWGDNSUnavailable
	}
	defer gate.Unlock()
	if (commit != nil || expected != nil) && !slices.Equal(c.activeDNS(), expected) {
		return errors.New("DNS каскада изменились, повторите просмотр")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.preflightAWGDNS(ctx, c, servers); err != nil {
		return err
	}
	previous := c.activeDNS()
	done := false
	defer func() {
		if !done {
			c.installDNS(previous)
		}
	}()
	c.installDNS(servers)
	ips, err := c.lookupAWG(ctx, "example.com.")
	if err != nil || !slices.ContainsFunc(ips, awgDNSAddress) || ctx.Err() != nil || !s.matchesAWGDNS(ctx, c) {
		return errors.New("AWG: проверка новых DNS не пройдена")
	}
	if commit != nil && commit() != nil {
		return errors.New("AWG: политика DNS не сохранена")
	}
	done = true
	return nil
}
