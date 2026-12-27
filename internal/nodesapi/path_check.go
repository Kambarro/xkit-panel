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
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func validPathOutbound(ob map[string]any) bool {
	return pathCandidate(tunnel.FlatOutbound(ob))
}

func pathCandidate(ob map[string]any) bool {
	st, _ := ob["streamSettings"].(map[string]any)
	return (ob["protocol"] == "vless" || ob["protocol"] == "hysteria") && st["network"] != "grpc" && validSingleHop(ob, 0)
}

func validSingleHop(ob map[string]any, expectedPort int) bool {
	ep, _ := ob["settings"].(map[string]any)
	if expectedPort != 0 && ep["port"] != expectedPort && ep["port"] != float64(expectedPort) {
		return false
	}
	host, _ := ep["address"].(string)
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && (ip.IsGlobalUnicast() || ip.IsLoopback())
}

// CheckPathOutbound probes one concrete master outbound without changing it.
// The duration includes the tunnel and verified HTTPS round trip, not Xray startup.
func CheckPathOutbound(ctx context.Context, outbound map[string]any) (time.Duration, error) {
	outbound = tunnel.FlatOutbound(outbound)
	if !pathCandidate(outbound) {
		return 0, errors.New("invalid path outbound")
	}
	return probeOutbound(ctx, outbound)
}

// CheckGRPCOutbound is diagnostic only; gRPC is not eligible for path selection.
func CheckGRPCOutbound(ctx context.Context, ob map[string]any, port int) (time.Duration, error) {
	ob = tunnel.FlatOutbound(ob)
	st, _ := ob["streamSettings"].(map[string]any)
	grpc, _ := st["grpcSettings"].(map[string]any)
	tlsCfg, _ := st["tlsSettings"].(map[string]any)
	service, _ := grpc["serviceName"].(string)
	sni, _ := tlsCfg["serverName"].(string)
	if ob["protocol"] != "vless" || st["network"] != "grpc" || st["security"] != "tls" ||
		tlsCfg["allowInsecure"] == true ||
		service == "" || sni == "" || port <= 0 || !validSingleHop(ob, port) {
		return 0, errors.New("invalid gRPC outbound")
	}
	return probeOutbound(ctx, ob)
}

func probeOutbound(ctx context.Context, outbound map[string]any) (time.Duration, error) {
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
	return targetHTTPS(ctx, conn, pathCheckHost)
}

func targetHTTPS(ctx context.Context, conn net.Conn, host string) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	secure := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if secure.HandshakeContext(ctx) != nil {
		return errors.New("path TLS failed")
	}
	// Do not follow redirects or send cookies, credentials or a user agent.
	path := "/generate_204"
	if host == fallbackHost {
		path = "/success.txt"
	}
	if _, err := io.WriteString(secure, "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return errors.New("path request failed")
	}
	limited := &io.LimitedReader{R: secure, N: 8192}
	resp, err := http.ReadResponse(bufio.NewReader(limited), nil)
	if err != nil {
		return errors.New("unexpected path response")
	}
	if host == fallbackHost {
		// A generic HTTP 200 (including a captive portal) is not proof.
		const want = "success\n"
		if resp.StatusCode == http.StatusOK {
			body, e := io.ReadAll(io.LimitReader(resp.Body, int64(len(want)+1)))
			if e == nil && limited.N > 0 && string(body) == want {
				return nil
			}
		}
		return errors.New("unexpected path response")
	}
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("unexpected path response")
	}
	return nil
}
