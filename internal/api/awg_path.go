package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/util"
)

var errAWGPrimaryHealthy = errors.New("AWG: primary path healthy, endpoint unchanged")
var errAWGRollback = errors.New("Не удалось подтвердить возврат прежнего адреса AWG. Требуется проверка ноды")

func awgSwitchFailure(probe, rollback error) error {
	if rollback == nil {
		return probe
	}
	return errors.Join(errAWGRollback, probe, rollback)
}

type awgPathTarget struct {
	address, serverName string
	roots               *x509.CertPool
}

// Fresh TCP and authenticated HTTPS through the userspace tunnel only. No
// system resolver, environment proxy, idle connections or redirect following.
func (target awgPathTarget) probe(ctx context.Context, client *amnezia.Client) (time.Duration, error) {
	if target.address == "" {
		target.address = "1.1.1.1:443"
		target.serverName = "one.one.one.one"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{ServerName: target.serverName, RootCAs: target.roots, MinVersion: tls.VersionTLS12},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return client.DialContext(ctx, "tcp", target.address)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+target.serverName+"/", nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0, fmt.Errorf("AWG: HTTPS status %d", resp.StatusCode)
	}
	return time.Since(start), nil
}

// Automatic failover must not move traffic off a working primary.
func (s *Server) switchAWGPath(ctx context.Context, id, ip string) (time.Duration, error) {
	return s.changeAWGPath(ctx, id, ip, false, 0)
}

// Owner selection and confirmed promotion bypass the guard, not verification.
func (s *Server) switchAWGPathExplicit(ctx context.Context, id, ip string) (time.Duration, error) {
	return s.changeAWGPath(ctx, id, ip, true, 0)
}

func (s *Server) changeAWGPath(ctx context.Context, id, ip string, explicit bool, first int) (time.Duration, error) {
	var next netip.Addr
	if ip != "" {
		var err error
		next, err = netip.ParseAddr(ip)
		next = next.Unmap()
		if err != nil || next.Zone() != "" || next.IsUnspecified() || next.IsMulticast() {
			return 0, errors.New("AWG: invalid endpoint IP")
		}
	}
	cascadesMu.Lock()
	c := cascades[id]
	cascadesMu.Unlock()
	if c == nil {
		return 0, errors.New("AWG: missing cascade")
	}
	if explicit || s.cascadeChecks == nil {
		if !c.pathMu.TryLock() {
			return 0, errors.New("AWG: path change in progress")
		}
	} else if !util.LockProbe(ctx, &c.pathMu) {
		return 0, errors.Join(errHealthUnknown, errPathBusy)
	}
	defer c.pathMu.Unlock()
	// Stop takes pathMu before closing the device. Do not hold the status
	// mutex or the registry lock across any network operation.
	c.mu.Lock()
	active := c.running && c.client != nil && c.client.Running()
	c.mu.Unlock()
	live := func() bool {
		cascadesMu.Lock()
		defer cascadesMu.Unlock()
		return cascades[id] == c
	}
	if !active || !live() {
		return 0, errors.New("AWG: inactive cascade")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	current, err := c.client.PinEndpointIP()
	if err != nil {
		return 0, err
	}
	if !c.originalIP.IsValid() {
		c.originalIP = current
	}
	if ip == "" {
		next = c.originalIP
	}
	check := func() (time.Duration, error) {
		if s.cascadeChecks != nil {
			return s.probeLockedAWG(ctx, c, first)
		}
		return c.pathTarget.probe(ctx, c.client)
	}
	if !explicit && current == c.originalIP && next != current {
		if _, err := check(); err == nil {
			return 0, errAWGPrimaryHealthy
		} else if errors.Is(err, errHealthUnknown) {
			return 0, err
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	if !live() {
		return 0, errHealthUnknown
	}
	if next != current {
		if err := c.client.SetEndpointIP(next); err != nil {
			return 0, err
		}
	}
	// An empty selection restores configuration, not reachability.
	if ip == "" {
		return 0, nil
	}
	elapsed, err := check()
	if err == nil {
		err = ctx.Err()
	}
	if !live() {
		err = errHealthUnknown
	}
	if err != nil {
		if next != current {
			err = awgSwitchFailure(err, c.client.SetEndpointIP(current))
		}
		return 0, err
	}
	return elapsed, nil
}
