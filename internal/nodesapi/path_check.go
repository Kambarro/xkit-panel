package nodesapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Xray decodes JSON fields case-insensitively. A second spelling must not
// override the checked protocol or destination when the map is serialized.
func pathFields(m map[string]any, names ...string) bool {
	for key := range m {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return false
			}
		}
	}
	return true
}

// Only the single-hop shapes produced by tunnel.Params.MasterOutbound.
func validPathOutbound(ob map[string]any) bool {
	st, _ := ob["streamSettings"].(map[string]any)
	ep, _ := ob["settings"].(map[string]any)
	sock, _ := st["sockopt"].(map[string]any)
	if !pathFields(ob, "protocol", "settings", "streamSettings", "proxySettings") ||
		!pathFields(st, "network", "security", "sockopt") || !pathFields(sock, "dialerProxy") ||
		ob["proxySettings"] != nil || sock["dialerProxy"] != nil {
		return false
	}
	switch ob["protocol"] {
	case "vless":
		if !((st["network"] == "tcp" || st["network"] == "xhttp") && st["security"] == "reality" || st["network"] == "ws" && st["security"] == "tls") {
			return false
		}
		next, _ := ep["vnext"].([]any)
		if len(next) != 1 || len(ep) != 1 {
			return false
		}
		ep, _ = next[0].(map[string]any)
	case "hysteria":
		if (ep["version"] != 2 && ep["version"] != float64(2)) || st["network"] != "hysteria" || st["security"] != "tls" {
			return false
		}
	default:
		return false
	}
	if !pathFields(ep, "address", "port") {
		return false
	}
	host, _ := ep["address"].(string)
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !(ip.IsGlobalUnicast() || ip.IsLoopback()) {
		return false
	}
	switch port := ep["port"].(type) {
	case int:
		return port > 0 && port <= 65535
	case float64:
		return port > 0 && port <= 65535 && float64(int(port)) == port
	}
	return false
}

// CheckPathOutbound probes one concrete master outbound without changing it.
// The duration includes the tunnel and verified HTTPS round trip, not Xray startup.
func CheckPathOutbound(ctx context.Context, outbound map[string]any) (time.Duration, error) {
	if !validPathOutbound(outbound) {
		return 0, errors.New("invalid path outbound")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	port, err := FreeTCPPort()
	if err != nil {
		return 0, errors.New("path listener unavailable")
	}
	// Fixed destination, no SOCKS proxy or routing rules. Xray defaults to
	// the only outbound; neither this process nor Xray has a direct fallback.
	in := map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door", "settings": map[string]any{"address": pathCheckHost, "port": 443, "network": "tcp"}}
	config, err := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "inbounds": []any{in}, "outbounds": []any{outbound}})
	if err != nil {
		return 0, errors.New("invalid path config")
	}
	cmd := exec.CommandContext(ctx, "/usr/local/bin/xray", "run", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(config)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = []string{"GOMEMLIMIT=48MiB", "GOMAXPROCS=1"}
	if cmd.Start() != nil {
		return 0, errors.New("cannot start path Xray")
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	addr := "127.0.0.1:" + strconv.Itoa(port)
	for attempt := 0; attempt < 80; attempt++ {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		if err == nil {
			start := time.Now()
			err = pathHTTPS(ctx, conn)
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if err != nil {
				return 0, err
			}
			return time.Since(start), nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-done:
			return 0, errors.New("path Xray exited")
		case <-time.After(25 * time.Millisecond):
		}
	}
	return 0, errors.New("path Xray not ready")
}

const pathCheckHost = "connectivitycheck.gstatic.com"

func pathHTTPS(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	secure := tls.Client(conn, &tls.Config{ServerName: pathCheckHost, MinVersion: tls.VersionTLS12})
	if secure.HandshakeContext(ctx) != nil {
		return errors.New("path TLS failed")
	}
	// No cookies, user agent, redirects, proxy environment or response body.
	if _, err := io.WriteString(secure, "GET /generate_204 HTTP/1.1\r\nHost: "+pathCheckHost+"\r\nConnection: close\r\n\r\n"); err != nil {
		return errors.New("path request failed")
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(secure, 8192)), nil)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		return errors.New("unexpected path response")
	}
	return nil
}
