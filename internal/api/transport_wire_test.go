package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/xray"
)

// run -test exercises only the core's own JSON reader. These tests send the
// panel's compiled protobuf to a separate, possibly older, running core.
func TestPanelTransportWire(t *testing.T) {
	cores := []string{"XKIT_XRAY_OLD_BIN", "XKIT_XRAY_NEW_BIN"}
	if os.Getenv(cores[0]) == "" && os.Getenv(cores[1]) == "" {
		t.Skip("set XKIT_XRAY_OLD_BIN and XKIT_XRAY_NEW_BIN to test both external cores")
	}
	for _, env := range cores {
		bin := os.Getenv(env)
		if bin == "" {
			t.Fatalf("missing %s: testing only one core would miss upgrade regressions", env)
		}
	}
	for i, env := range cores {
		bin := os.Getenv(env)
		t.Run(env, func(t *testing.T) {
			c := startHy2Server(t, bin)
			// Use the original loopback-capable direct path before SwitchPath replaces it.
			t.Run("PROXY", func(t *testing.T) { checkWireProxy(t, c) })
			for _, tc := range []struct{ name, stream string }{
				{"tcp", `{"network":"tcp"}`},
				{"explicit", `{"network":"raw","rawSettings":{"acceptProxyProtocol":true}}`},
				{"xhttp", `{"network":"xhttp","xhttpSettings":{"path":"/wire"}}`},
				{"ws", `{"network":"ws","wsSettings":{"path":"/wire"}}`},
			} {
				t.Run("in-"+tc.name, func(t *testing.T) {
					ln, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					addr := ln.Addr().String()
					port := ln.Addr().(*net.TCPAddr).Port
					ln.Close()
					cfg := fmt.Sprintf(`{"listen":"127.0.0.1","tag":"wire","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[]},"streamSettings":%s}`, port, tc.stream)
					if err := c.AddInbound(t.Context(), cfg); err != nil {
						t.Fatal(err)
					}
					defer c.RemoveInbound(t.Context(), "wire")
					if !c.InboundExists(t.Context(), "wire") {
						t.Fatal("inbound not registered")
					}
					got := firstLiveInbounds(t.Context(), c.Handler)["wire"]
					if !xray.InboundMatches(got, []byte(cfg)) {
						t.Fatal("setup no longer recognizes its own live transport")
					}
					got.Tag = "another-inbound"
					if xray.InboundMatches(got, []byte(cfg)) {
						t.Fatal("setup failed to detect a changed inbound")
					}
					conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					conn.Close()
				})
				t.Run("out-"+tc.name, func(t *testing.T) {
					var stream map[string]any
					if err := json.Unmarshal([]byte(tc.stream), &stream); err != nil {
						t.Fatal(err)
					}
					snap, err := xray.ParseRoutingConfig(`{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}`)
					if err != nil {
						t.Fatal(err)
					}
					ob := map[string]any{"protocol": "freedom", "settings": map[string]any{}, "streamSettings": stream}
					c.LockRules()
					err = c.SwitchPath(t.Context(), "direct", ob, snap)
					c.UnlockRules()
					if err != nil {
						t.Fatal(err)
					}
					if match, e := c.CascadeMatches(t.Context(), "direct", ob, true); e != nil || !match {
						t.Fatal("wrong live outbound", match, e)
					}
					if match, e := c.CascadeMatches(t.Context(), "direct", ob, false); e == nil || match {
						t.Fatal("ignored dynamic path")
					}
					if match, e := c.CascadeMatches(t.Context(), "direct", map[string]any{"protocol": "blackhole"}, true); e != nil || match {
						t.Fatal("accepted different outbound", e)
					}
					c.LockRules()
					defer c.UnlockRules()
					if !c.HasPath("direct") {
						t.Fatal("missing live path")
					}
				})
			}
			for _, network := range []string{"tcp", "xhttp"} {
				t.Run("transfer-"+network, func(t *testing.T) { checkWireTransfer(t, bin, bin, network) })
				t.Run("mixed-"+network, func(t *testing.T) { checkWireTransfer(t, bin, os.Getenv(cores[1-i]), network) })
			}
		})
	}
}

func wirePort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// The HTTP server will reject the PROXY preamble unless Xray consumes it.
func checkWireProxy(t *testing.T, c *xray.Client) {
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "proxy-ok") }))
	defer dst.Close()
	port := wirePort(t)
	cfg := fmt.Sprintf(`{"listen":"127.0.0.1","tag":"proxy-wire","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":%d,"network":"tcp"},"streamSettings":{"network":"raw","rawSettings":{"acceptProxyProtocol":true}}}`, port, dst.Listener.Addr().(*net.TCPAddr).Port)
	if err := c.AddInbound(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	defer c.RemoveInbound(t.Context(), "proxy-wire")
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = fmt.Fprintf(conn, "PROXY TCP4 127.0.0.2 127.0.0.1 40000 %d\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", port); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil || resp.StatusCode != 200 || string(body) != "proxy-ok" {
		t.Fatalf("PROXY header not consumed: HTTP %d (%v)", resp.StatusCode, err)
	}
}

// Require actual transfer: accepting AddOutbound alone does not prove a dialer exists.
func checkWireTransfer(t *testing.T, clientBin, serverBin, network string) {
	server := startHy2Server(t, serverBin)
	client := startHy2Server(t, clientBin)
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "wire-ok") }))
	defer dst.Close()
	port := wirePort(t)
	id := "00000000-0000-4000-8000-000000000001"
	stream := map[string]any{"network": network}
	if network == "xhttp" {
		stream["xhttpSettings"] = map[string]any{"path": "/wire", "mode": "auto"}
	}
	data, e := json.Marshal(stream)
	if e != nil {
		t.Fatal(e)
	}
	inbound := fmt.Sprintf(`{"listen":"127.0.0.1","tag":"wire","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":%q}]},"streamSettings":%s}`, port, id, data)
	if e = server.AddInbound(t.Context(), inbound); e != nil {
		t.Fatal(e)
	}
	socks := wirePort(t)
	if e = client.AddInbound(t.Context(), fmt.Sprintf(`{"listen":"127.0.0.1","tag":"test-in","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}`, socks)); e != nil {
		t.Fatal(e)
	}
	snap, e := xray.ParseRoutingConfig(`{"rules":[{"type":"field","inboundTag":["test-in"],"outboundTag":"direct"}]}`)
	if e != nil {
		t.Fatal(e)
	}
	ob := map[string]any{"protocol": "vless", "settings": map[string]any{"address": "127.0.0.1", "port": port, "id": id, "encryption": "none"}, "streamSettings": stream}
	client.LockRules()
	e = client.SwitchPath(t.Context(), "direct", ob, snap)
	client.UnlockRules()
	if e != nil {
		t.Fatal(e)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", socks)
	code, body, e := socksGET(addr, dst.URL, 5*time.Second)
	if e != nil || code != 200 || body != "wire-ok" {
		t.Fatalf("no traffic via %s: %v, HTTP %d", network, e, code)
	}
	if e = server.RemoveInbound(t.Context(), "wire"); e != nil {
		t.Fatal(e)
	}
	if code, _, e = socksGET(addr, dst.URL, 2*time.Second); e == nil && code == 200 {
		t.Fatal("traffic bypassed test transport")
	}
}
