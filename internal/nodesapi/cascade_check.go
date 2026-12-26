package nodesapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// ErrProbeUnavailable marks an inconclusive local failure, not a failed route.
var ErrProbeUnavailable = errors.New("cascade probe unavailable")

var cascadeHosts = [...]string{pathCheckHost, "cp.cloudflare.com"}

// CheckCascadeHTTPS makes a single verified request. The caller must dial the
// supplied host:port through the active tunnel, including its DNS resolution.
func CheckCascadeHTTPS(ctx context.Context, target int, dial func(context.Context, string) (net.Conn, error)) (time.Duration, error) {
	if target < 0 || target >= len(cascadeHosts) || dial == nil || ctx.Err() != nil {
		return 0, ErrProbeUnavailable
	}
	host := cascadeHosts[target]
	start := time.Now()
	conn, err := dial(ctx, host+":443")
	if err == nil {
		if conn == nil {
			return 0, ErrProbeUnavailable
		}
		err = targetHTTPS(ctx, conn, host)
	} else {
		for _, local := range []error{ErrProbeUnavailable, context.Canceled, syscall.EMFILE, syscall.ENFILE, syscall.ENOMEM, syscall.ENOBUFS} {
			if errors.Is(err, local) {
				return 0, ErrProbeUnavailable
			}
		}
		err = errors.New("cascade dial failed")
	}
	if ctx.Err() == context.Canceled {
		return 0, ErrProbeUnavailable
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// Keep the exact working transport (including SNI, keys, pin and MSS). In
// particular, XHTTP downloadSettings and UDP hopping are not single endpoints.
func cascadeOutbound(ob map[string]any, port int) []byte {
	ob = tunnel.FlatOutbound(ob)
	ep, _ := ob["settings"].(map[string]any)
	host, _ := ep["address"].(string)
	if port <= 0 || ep["port"] != port && ep["port"] != float64(port) || !validSingleHop(ob, port) && !camoDomainOK(host) {
		return nil
	}
	st, _ := ob["streamSettings"].(map[string]any)
	if !cascadeStream(st) {
		return nil
	}
	raw, _ := json.Marshal(ob)
	return raw
}

func cascadeStream(st map[string]any) bool {
	fields := func(m map[string]any, allowed ...string) bool {
		for k := range m {
			if !slices.Contains(allowed, k) {
				return false
			}
		}
		return true
	}
	nonempty := func(v any) bool { s, _ := v.(string); return strings.TrimSpace(s) != "" }
	sock, _ := st["sockopt"].(map[string]any)
	if !fields(sock, "tcpMaxSeg") {
		return false
	}
	network, _ := st["network"].(string)
	security, _ := st["security"].(string)
	sec, _ := st[security+"Settings"].(map[string]any)
	tr, _ := st[network+"Settings"].(map[string]any)
	if !nonempty(sec["serverName"]) {
		return false
	}
	if security == "reality" {
		if !fields(sec, "show", "fingerprint", "serverName", "publicKey", "shortId") || sec["show"] == true || !nonempty(sec["publicKey"]) || !nonempty(sec["fingerprint"]) {
			return false
		}
	} else if !fields(sec, "serverName", "fingerprint", "pinnedPeerCertSha256", "alpn", "allowInsecure") || sec["allowInsecure"] != nil && sec["allowInsecure"] != false {
		return false
	}
	if network == "hysteria" {
		if !fields(st, "network", "security", "tlsSettings", "hysteriaSettings", "finalmask") || !fields(tr, "version", "auth") || tr["version"] != 2 && tr["version"] != float64(2) || !nonempty(tr["auth"]) {
			return false
		}
		alpn, _ := json.Marshal(sec["alpn"])
		if string(alpn) != `["h3"]` {
			return false
		}
		if st["finalmask"] == nil {
			return true
		}
		mask, _ := st["finalmask"].(map[string]any)
		udp, _ := mask["udp"].([]any)
		if len(mask) != 1 || len(udp) != 1 {
			return false
		}
		item, _ := udp[0].(map[string]any)
		cfg, _ := item["settings"].(map[string]any)
		return len(item) == 2 && item["type"] == "salamander" && len(cfg) == 1 && nonempty(cfg["password"])
	}
	if !fields(st, "network", "security", "sockopt", security+"Settings", network+"Settings") {
		return false
	}
	switch network {
	case "tcp":
		return st["tcpSettings"] == nil
	case "xhttp":
		return fields(tr, "path", "mode") && nonempty(tr["path"])
	case "ws":
		return fields(tr, "path", "host") && nonempty(tr["path"])
	case "grpc":
		return fields(tr, "serviceName", "multiMode") && nonempty(tr["serviceName"])
	}
	return false
}
