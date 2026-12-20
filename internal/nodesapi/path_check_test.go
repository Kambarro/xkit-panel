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
		ob, err := (tunnel.Params{Host: "2001:db8::1", Port: 443, Transport: kind, SNI: "probe.invalid"}).MasterOutbound("node")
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
	ob, _ := (tunnel.Params{Host: "192.0.2.1", Port: 443, Transport: tunnel.WSTLS, SNI: "probe.invalid"}).MasterOutbound("node")
	ob["protocoL"] = "freedom"
	if validPathOutbound(ob) {
		t.Fatal("case-insensitive protocol override")
	}
	delete(ob, "protocoL")
	settings := ob["settings"].(map[string]any)
	next := settings["vnext"].([]any)
	settings["vnext"] = append(next, next[0])
	if validPathOutbound(ob) {
		t.Fatal("multiple endpoints")
	}
	settings["vnext"] = next
	next[0].(map[string]any)["address"] = "probe.invalid"
	if validPathOutbound(ob) {
		t.Fatal("not a literal IP")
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
				after, _ := json.Marshal(ob)
				if !bytes.Equal(before, after) {
					t.Fatal("outbound changed")
				}
				if kind == tunnel.WSTLS {
					ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
					defer cancel()
					endpoint := ob["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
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
