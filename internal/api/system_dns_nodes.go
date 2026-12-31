package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
	"github.com/miekg/dns"
)

var errSystemDNSNodes = errors.New("node verification unavailable")

type systemDNSNode struct {
	dnsTargetIdentity
	id, defaultMTU string
	mtu            int
	path           pathPreference
}

func (s *Server) systemDNSNodes(ctx context.Context) ([]systemDNSNode, error) {
	rows, err := s.store.DB().QueryContext(ctx, `SELECT n.id,n.host,n.tunnel,n.created_at,n.port,n.ssh_port,n.tunnel_cfg,
 coalesce(n.mtu,0),coalesce((SELECT value FROM settings WHERE key='mtu_default_node'),''),
 coalesce(p.value,'{"Mode":"legacy"}'),coalesce(a.port,0),coalesce(a.node_pub,''),a.node_id IS NOT NULL
 FROM nodes n LEFT JOIN settings p ON p.key='node_path_v1:'||n.id
 LEFT JOIN awg_cascades a ON a.node_id=n.id AND a.enabled=1
 WHERE n.enabled=1 AND n.health<>'provisioning' ORDER BY n.id`)
	if err != nil {
		return nil, errSystemDNSNodes
	}
	defer rows.Close()
	var nodes []systemDNSNode
	for rows.Next() {
		var n systemDNSNode
		var cfg, pref string
		if rows.Scan(&n.id, &n.Host, &n.Transport, &n.Created, &n.Port, &n.SSH, &cfg,
			&n.mtu, &n.defaultMTU, &pref, &n.PeerPort, &n.Peer, &n.AWG) != nil {
			return nil, errSystemDNSNodes
		}
		if _, err := netip.ParseAddr(n.Host); err == nil {
			continue
		}
		if n.id == "" || len(n.Host) > 253 || !dnsPathName.MatchString(n.Host) ||
			n.Port < 1 || n.Port > 65535 || n.Transport == "" ||
			json.Unmarshal([]byte(pref), &n.path) != nil || !validPathMode(n.path.Mode) {
			return nil, errSystemDNSNodes
		}
		transport := n.Transport
		if n.AWG {
			if n.PeerPort < 1 || n.PeerPort > 65535 || n.Peer == "" {
				return nil, errSystemDNSNodes
			}
			transport = "awg"
		}
		if p := n.path; p.Mode != "legacy" && (p.Host != n.Host || p.Port != n.Port || p.Transport != transport ||
			(p.Active != "ipv4" && p.Active != "ipv6") || (p.Mode != "auto" && p.Mode != "optimal" && p.Mode != p.Active)) {
			return nil, errSystemDNSNodes
		}
		n.Config = sha256.Sum256([]byte(cfg))
		nodes = append(nodes, n)
	}
	if rows.Err() != nil {
		return nil, errSystemDNSNodes
	}
	return nodes, nil
}

func (s *Server) checkSystemDNSNodes(ctx context.Context, budget int) (total, passed int, err error) {
	if budget < 1 || budget > 30 || s.store == nil {
		return 0, 0, errSystemDNSNodes
	}
	nodes, err := s.systemDNSNodes(ctx)
	if err != nil {
		return 0, 0, err
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	// Match the cascade monitor's two concurrent probes; never hold DB rows during I/O.
	slots := make(chan struct{}, 2)
	for _, n := range nodes {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			probe, stop := context.WithTimeout(ctx, time.Duration(budget)*time.Second)
			defer stop()
			ok, e := s.checkSystemDNSNode(probe, n)
			mu.Lock()
			defer mu.Unlock()
			if e != nil {
				err = e
			} else if ok {
				passed++
			}
		})
	}
	wg.Wait()
	current, e := s.systemDNSNodes(ctx)
	if ctx.Err() != nil {
		return len(nodes), 0, ctx.Err()
	}
	if err != nil || e != nil || !slices.Equal(nodes, current) {
		return len(nodes), 0, errSystemDNSNodes
	}
	return len(nodes), passed, nil
}

func (s *Server) checkSystemDNSNode(ctx context.Context, n systemDNSNode) (bool, error) {
	// Use system defaults without joining a lookup started before the DNS change.
	var resolver net.Resolver
	ips, err := resolver.LookupNetIP(ctx, "ip", dns.Fqdn(n.Host))
	if err != nil || len(ips) == 0 || ctx.Err() != nil {
		return false, nil
	}
	// Omit saved health: cascadeChecks must request a fresh transport even for ALIVE.
	route := store.Node{ID: n.id, Host: n.Host, Tunnel: n.Transport, Port: n.Port}
	switch {
	case s.cascadeChecks == nil:
		return false, errSystemDNSNodes
	case n.AWG:
		_, err = s.probeActiveAWG(ctx, n.id, 0)
	case n.path.Mode == "legacy":
		_, _, err = s.probeLegacy(ctx, route, 0)
	default:
		err = s.probeSystemDNSPath(ctx, route, n.path.Active)
	}
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil || !time.Now().Before(deadline) || errors.Is(err, errHealthFailed) ||
		errors.Is(err, nodesapi.ErrCascadeEndpointDNS) || errors.Is(err, errAWGExitDNS) {
		return false, nil
	}
	if err != nil {
		return false, errSystemDNSNodes
	}
	return true, nil
}

// Probe the installed outbound, not an address chosen from this DNS reply.
func (s *Server) probeSystemDNSPath(ctx context.Context, n store.Node, active string) error {
	v, ok := s.nodePaths.Load(n.ID)
	if !ok {
		return errHealthFailed
	}
	slot := v.(*pathSlot)
	if !util.LockProbe(ctx, &slot.mu) {
		return errPathBusy
	}
	ob, family := slot.installed, slot.active
	slot.mu.Unlock()
	if ob == nil {
		return errHealthFailed
	}
	if family != active {
		return errSystemDNSNodes
	}
	h := s.cascadeChecks
	if err := h.running(ctx, n.ID, ob, true); err != nil {
		return err
	}
	_, err := h.outbound(ctx, n, ob, 0)
	if h.running(ctx, n.ID, ob, true) != nil {
		return errSystemDNSNodes
	}
	return err
}
