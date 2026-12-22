package nodesapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestPathCheckConfig(t *testing.T) {
	for _, kind := range []tunnel.Transport{tunnel.TCPReality, tunnel.XHTTPReality, tunnel.WSTLS, tunnel.Hysteria2} {
		ob, err := (tunnel.Params{Host: "2001:db8::1", Port: 443, Transport: kind, SNI: "probe.invalid", UUID: "user"}).MasterOutbound("node")
		if err != nil || !validPathOutbound(ob) {
			t.Fatalf("rejected %v", kind)
		}
	}
	for _, ob := range []map[string]any{nil, {"protocol": "freedom"}, {"protocol": "vless"}} {
		if _, err := CheckPathOutbound(context.Background(), ob); err == nil {
			t.Fatal("accepted invalid outbound")
		}
	}
}

func TestPathCheckRejectsAmbiguousEndpoint(t *testing.T) {
	ob, _ := (tunnel.Params{Host: "192.0.2.1", Port: 443, Transport: tunnel.WSTLS, SNI: "probe.invalid", UUID: "user"}).MasterOutbound("node")
	ob["protocoL"] = "freedom"
	if validPathOutbound(ob) {
		t.Fatal("case-insensitive protocol override")
	}
	delete(ob, "protocoL")
	ep := ob["settings"].(map[string]any)
	ep["address"] = "probe.invalid"
	if validPathOutbound(ob) {
		t.Fatal("not a literal IP")
	}
	user := map[string]any{"id": "user", "encryption": "none", "flow": ""}
	server := map[string]any{"address": "192.0.2.1", "port": 443, "users": []any{user}}
	legacy := map[string]any{"vnext": []any{server}}
	ob["settings"] = legacy
	if !validPathOutbound(ob) {
		t.Fatal("rejected legacy outbound")
	}
	for _, bad := range []any{nil, []any{}, []any{nil}, []any{server, server}, []any{"bad"}} {
		legacy["vnext"] = bad
		if validPathOutbound(ob) {
			t.Errorf("invalid endpoint: %v", bad)
		}
	}
	legacy["vnext"] = []any{server}
	for _, bad := range []any{nil, []any{}, []any{nil}, []any{user, user}, []any{"bad"}} {
		server["users"] = bad
		if validPathOutbound(ob) {
			t.Errorf("invalid user: %v", bad)
		}
	}
	server["users"] = []any{user}
	for _, obj := range []map[string]any{legacy, server, user} {
		obj["extra"] = false
		if validPathOutbound(ob) {
			t.Error("unknown field ignored")
		}
		delete(obj, "extra")
	}
}

func TestPathCheckGRPCDiagnosticOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // The probe checks context immediately after validating the outbound.
	ob, err := (tunnel.Params{Host: "2001:db8::1", Port: 443, Transport: tunnel.GRPCTLS, SNI: "probe.invalid", UUID: "user"}).MasterOutbound("node")
	if err != nil || validPathOutbound(ob) {
		t.Fatal("gRPC must not become a path candidate", err)
	}
	if _, err := CheckGRPCOutbound(ctx, ob, 443); !errors.Is(err, context.Canceled) {
		t.Fatal("valid gRPC did not reach the probe", err)
	}
	reject := func(port int) {
		t.Helper()
		if _, err := CheckGRPCOutbound(ctx, ob, port); err == nil || errors.Is(err, context.Canceled) {
			t.Fatal("invalid gRPC reached the probe")
		}
	}
	reject(8443)
	st := ob["streamSettings"].(map[string]any)
	tlsCfg := st["tlsSettings"].(map[string]any)
	ep := ob["settings"].(map[string]any)
	for _, change := range []struct {
		obj   map[string]any
		key   string
		value any
	}{
		{ob, "protocol", "freedom"}, {ob, "proxySettings", map[string]any{}},
		{st, "Network", "ws"}, {st, "network", "ws"}, {st, "security", "none"},
		{st, "sockopt", map[string]any{"DialerProxy": "other"}},
		{st, "grpcSettings", nil}, {st, "tlsSettings", nil},
		{tlsCfg, "allowInsecure", true}, {tlsCfg, "serverName", ""},
		{ep, "vnext", []any{}}, {ep, "users", []any{}}, {ep, "port", 443.5},
		{ep, "address", "probe.invalid"}, {ep, "Address", "192.0.2.1"},
	} {
		old := change.obj[change.key]
		change.obj[change.key] = change.value
		reject(443)
		if old == nil {
			delete(change.obj, change.key)
		} else {
			change.obj[change.key] = old
		}
	}
}

func TestPathCheckUntrustedTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("sent request to untrusted server")
		w.WriteHeader(204)
	}))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if pathHTTPS(ctx, conn) == nil {
		t.Fatal("untrusted TLS accepted")
	}
}

func TestPathCheckIsolated(t *testing.T) {
	if os.Getenv("XKIT_PATH_NETNS") != "yes" {
		t.Skip("run scripts/test-path-check.sh")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not isolated")
	}
	cert, e := tls.LoadX509KeyPair("/run/cert", "/run/key")
	if e != nil {
		t.Fatal(e)
	}
	var status atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "connectivitycheck.gstatic.com" || r.TLS.ServerName != r.Host || r.RequestURI != "/generate_204" || r.Method != "GET" || r.UserAgent() != "" {
			t.Error("unexpected probe request")
		}
		w.WriteHeader(int(status.Load()))
	}))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	target.StartTLS()
	defer target.Close()
	keys, e := exec.Command("/usr/local/bin/xray", "x25519").Output()
	if e != nil {
		t.Fatal(e)
	}
	priv, pub := ParseX25519(string(keys))
	for _, host := range []string{"127.0.0.2", "::1"} {
		for _, kind := range []tunnel.Transport{tunnel.TCPReality, tunnel.XHTTPReality, tunnel.WSTLS, tunnel.Hysteria2} {
			t.Run(string(kind)+host, func(t *testing.T) {
				port, e := FreeTCPPort()
				if e != nil {
					t.Fatal(e)
				}
				tp := tunnel.Params{Host: host, Port: port, Transport: kind, SNI: "probe.invalid", UUID: "11111111-2222-4333-8444-555555555555", PrivateKey: priv, PublicKey: pub, ShortID: "11223344", Hy2Pass: "fixture", Hy2Obfs: "fixture-mask"}
				in, e := tp.NodeInbound()
				if e != nil {
					t.Fatal(e)
				}
				in["listen"] = host
				ob, e := tp.MasterOutbound("node")
				if e != nil {
					t.Fatal(e)
				}
				if kind == tunnel.WSTLS || kind == tunnel.Hysteria2 {
					pin, e := probeTLS(in, tp.SNI)
					if e != nil {
						t.Fatal(e)
					}
					ob["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["pinnedPeerCertSha256"] = pin
				}
				redirect := map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": target.Listener.Addr().String(), "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}
				cfg, e := json.Marshal(map[string]any{"inbounds": []any{in}, "outbounds": []any{redirect}})
				if e != nil {
					t.Fatal(e)
				}
				node := exec.Command("/usr/local/bin/xray", "run", "-config", "stdin:")
				node.Stdin = bytes.NewReader(cfg)
				if e = node.Start(); e != nil {
					t.Fatal(e)
				}
				defer func() { node.Process.Kill(); node.Wait() }()
				time.Sleep(150 * time.Millisecond)
				before, _ := json.Marshal(ob)
				status.Store(204)
				if elapsed, e := CheckPathOutbound(context.Background(), ob); e != nil || elapsed <= 0 {
					t.Fatal(elapsed, e)
				}
				if kind != tunnel.Hysteria2 {
					flat := ob["settings"]
					ob["settings"] = map[string]any{"vnext": []any{map[string]any{"address": host, "port": port,
						"users": []any{map[string]any{"id": tp.UUID, "encryption": "none", "flow": ""}}}}}
					legacy, _ := json.Marshal(ob)
					if elapsed, e := CheckPathOutbound(context.Background(), ob); e != nil || elapsed <= 0 {
						t.Fatal("legacy probe", elapsed, e)
					}
					if got, _ := json.Marshal(ob); !bytes.Equal(legacy, got) {
						t.Fatal("legacy outbound changed")
					}
					ob["settings"] = flat
				}
				after, _ := json.Marshal(ob)
				if !bytes.Equal(before, after) {
					t.Fatal("outbound changed")
				}
				if kind == tunnel.WSTLS {
					ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
					defer cancel()
					endpoint := ob["settings"].(map[string]any)
					stalled, e := net.Listen("tcp", "127.0.0.1:0")
					if e != nil {
						t.Fatal(e)
					}
					defer stalled.Close()
					endpoint["address"] = "127.0.0.1"
					endpoint["port"] = stalled.Addr().(*net.TCPAddr).Port
					if elapsed, e := CheckPathOutbound(ctx, ob); elapsed != 0 || !errors.Is(e, context.DeadlineExceeded) {
						t.Fatal("failed to honor endpoint/deadline", elapsed, e)
					}
					endpoint["address"] = host
					endpoint["port"] = port
				}
				status.Store(302)
				if _, e := CheckPathOutbound(context.Background(), ob); e == nil {
					t.Fatal("accepted redirect")
				}
			})
		}
	}
}
