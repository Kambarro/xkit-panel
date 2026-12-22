package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestTunnelCheckTCPOnlyIsNotHealthy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close() // TCP доступен, TLS handshake не проходит
		}
	}()

	binDir := t.TempDir()
	sshStub := "#!/bin/sh\ncase \"$*\" in\n  *'systemctl is-active xray'*) echo active ;;\n  *'ss -tln'*) echo LISTEN ;;\n  *) echo OK ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(sshStub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	st := testStoreAPI(t)
	port := ln.Addr().(*net.TCPAddr).Port
	if err := st.UpsertNode(store.Node{ID: "node-tcp-only", Host: "127.0.0.1", Port: port, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "test.local")
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/test-tunnel", strings.NewReader(`{"id":"node-tcp-only"}`))
	rec := httptest.NewRecorder()
	srv.testTunnel(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var response struct {
		OK     bool `json:"ok"`
		Checks []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
			Msg  string `json:"msg"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.OK {
		t.Fatal("TCP-only нода ложно признана исправной при failed TLS")
	}
	var tunnelFound bool
	for _, check := range response.Checks {
		if check.Name == "tunnel" {
			tunnelFound = true
			if check.OK {
				t.Fatal("строка tunnel ложно успешна при failed TLS")
			}
			if !strings.Contains(check.Msg, "TLS не прошёл") {
				t.Fatalf("потеряна причина деградации: %s", check.Msg)
			}
		}
	}
	if !tunnelFound {
		t.Fatal("проверка tunnel отсутствует")
	}
}
func stubNodeCheckSSH(t *testing.T, port int) {
	t.Helper()
	bin := t.TempDir()
	stub := fmt.Sprintf(`#!/bin/sh
case "$*" in
 *'StrictHostKeyChecking=yes'*'ss -Hln -u '*':%d'*) printf 'xray\nport\nconfig\nagent\ndisk=17\nntp\ncert\nufw=Status: active\n';;
 *) exit 1;;
esac
`, port)
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
}

func assertFullNodeCheck(t *testing.T, s *Server, id string, want bool) {
	t.Helper()
	w := httptest.NewRecorder()
	s.nodeCheck(w, httptest.NewRequest("GET", "/api/nodes/check?id="+id+"&full=1", nil))
	var resp struct {
		Full, Healthy bool
		Passed, Total int
		Checks        []struct {
			Name, Detail string
			OK           bool
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Healthy != want || resp.Total != len(resp.Checks) || resp.Total < 2 || resp.Healthy != (resp.Total == resp.Passed) || strings.Contains(w.Body.String(), "secret-output") {
		t.Fatal(w.Body.String())
	}
	tunnels := 0
	for _, c := range resp.Checks {
		if c.Name == "Туннель" {
			tunnels++
			if c.OK != want || c.Detail == "" {
				t.Fatal(w.Body.String())
			}
		}
	}
	if !resp.Full || tunnels != 1 {
		t.Fatalf("full=%v, tunnel rows=%d", resp.Full, tunnels)
	}
}

func TestFullNodeCheckHy2(t *testing.T) {
	st := testStoreAPI(t)
	s := &Server{store: st}
	n := store.Node{ID: "fixture", Host: "127.0.0.1", Port: 443, Tunnel: "hy2", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	stubNodeCheckSSH(t, n.Port)
	slot := s.pathSlot(n.ID)
	slot.active, slot.endpoint = "ipv4", "127.0.0.2"
	for _, kind := range []tunnel.Transport{tunnel.Hysteria2, tunnel.WSTLS} {
		count := 0
		s.pathOps = &pathOperations{test: func(_ context.Context, got store.Node, ip string) (map[string]any, time.Duration, error) {
			count++
			if got.ID != n.ID || ip != slot.endpoint {
				t.Fatal("wrong route")
			}
			ob, err := (tunnel.Params{Host: ip, Port: n.Port, Transport: kind}).MasterOutbound(n.ID)
			return ob, time.Millisecond, err
		}}
		assertFullNodeCheck(t, s, n.ID, kind == tunnel.Hysteria2)
		if count != 1 {
			t.Fatal("route probes", count)
		}
	}
}

func TestLegacyTunnelCheckUDP(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	st := testStoreAPI(t)
	n := store.Node{ID: "fixture", Host: "127.0.0.1", Port: server.Listener.Addr().(*net.TCPAddr).Port, Tunnel: "hysteria2", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	stubNodeCheckSSH(t, n.Port)
	srv := &Server{store: st, pathOps: &pathOperations{test: func(context.Context, store.Node, string) (map[string]any, time.Duration, error) {
		return nil, 0, fmt.Errorf("secret-output")
	}}}
	w := httptest.NewRecorder()
	srv.testTunnel(w, httptest.NewRequest("POST", "/api/nodes/test-tunnel", strings.NewReader(`{"id":"fixture"}`)))
	var resp struct {
		Node   string
		OK     bool
		Checks []struct {
			Name, Msg string
			OK        bool
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.OK || resp.Node != n.ID || len(resp.Checks) != 4 || strings.Contains(w.Body.String(), "secret-output") {
		t.Fatal(w.Body.String())
	}
	if c := resp.Checks[3]; c.Name != "tunnel" || c.OK || c.Msg == "" || strings.Contains(w.Body.String(), `"full":`) {
		t.Fatal(w.Body.String())
	}
}

func TestFullNodeCheckInvalidAWGPort(t *testing.T) {
	st := testStoreAPI(t)
	n := store.Node{ID: "fixture", Host: "127.0.0.1", Port: 443, Tunnel: "hy2", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAWGCascade(store.AWGCascade{NodeID: n.ID, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	stubNodeCheckSSH(t, n.Port)
	srv := &Server{store: st, pathOps: &pathOperations{test: func(context.Context, store.Node, string) (map[string]any, time.Duration, error) {
		t.Fatal("tested a fallback transport for AWG")
		return nil, 0, nil
	}}}
	assertFullNodeCheck(t, srv, n.ID, false)
}

// Use the network namespace and throwaway certificate from scripts/test-path-check.sh.
func TestFullNodeCheckGRPCIsolated(t *testing.T) {
	if os.Getenv("XKIT_PATH_NETNS") != "yes" {
		t.Skip("requires the isolated path-check fixture")
	}
	if links, err := net.Interfaces(); err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not isolated")
	}
	cert, err := tls.LoadX509KeyPair("/run/cert", "/run/key")
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/generate_204" || r.Host != "connectivitycheck.gstatic.com" {
			t.Error("wrong HTTPS probe")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	target.StartTLS()
	defer target.Close()
	port, err := nodesapi.FreeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	p := tunnel.Params{Transport: tunnel.GRPCTLS, Host: "1.1.1.1", Port: port, UUID: "11111111-2222-4333-8444-555555555555", ServiceName: "fixture", SNI: "connectivitycheck.gstatic.com", TLSCert: "/run/cert", TLSKey: "/run/key"}
	in, err := p.NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	in["listen"] = p.Host
	redirect := map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": target.Listener.Addr().String(), "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}
	config, err := json.Marshal(map[string]any{"inbounds": []any{in}, "outbounds": []any{redirect}})
	if err != nil {
		t.Fatal(err)
	}
	node := exec.Command("/usr/local/bin/xray", "run", "-config", "stdin:")
	node.Stdin = bytes.NewReader(config)
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { node.Process.Kill(); node.Wait() }()
	st := testStoreAPI(t)
	s := &Server{store: st}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nprintf 'xray\\nport\\nconfig\\nagent\\ndisk=17\\nntp\\ncert\\nufw=Status: active\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	old := masterConfigPath
	masterConfigPath = filepath.Join(dir, "master.json")
	t.Cleanup(func() { masterConfigPath = old })
	n := store.Node{ID: "grpc-fixture", Host: p.Host, Port: p.Port, Enabled: true}
	ob, err := p.MasterOutbound(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	stream := ob["streamSettings"].(map[string]any)
	stream["tlsSettings"].(map[string]any)["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))
	for _, tr := range []string{"grpc", "grpc-tls"} {
		n.Tunnel = tr
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
		for _, svc := range []string{p.ServiceName, "wrong-service"} {
			stream["grpcSettings"].(map[string]any)["serviceName"] = svc
			raw, err := json.Marshal(map[string]any{"outbounds": []any{ob}})
			if err != nil || os.WriteFile(masterConfigPath, raw, 0600) != nil {
				t.Fatal("cannot create master fixture")
			}
			if _, _, err := s.pathOperations().test(t.Context(), n, n.Host); err == nil || err.Error() != "invalid path outbound" {
				t.Fatal("gRPC allowed for route switching", err)
			}
			assertFullNodeCheck(t, s, n.ID, svc == p.ServiceName)
			if got, err := os.ReadFile(masterConfigPath); err != nil || !bytes.Equal(raw, got) {
				t.Fatal("master configuration changed")
			}
		}
	}
}

func TestCheckNodeRouteRequiresMatchingHop(t *testing.T) {
	n := store.Node{ID: "n", Tunnel: "ws-tls", Port: 443}
	for _, settings := range []string{flatPathSettings, legacyPathSettings} {
		var ep map[string]any
		if err := json.Unmarshal([]byte(settings), &ep); err != nil {
			t.Fatal(err)
		}
		ob := map[string]any{"protocol": "vless", "settings": ep, "streamSettings": map[string]any{"network": "ws", "security": "tls"}}
		s := &Server{pathOps: &pathOperations{test: func(context.Context, store.Node, string) (map[string]any, time.Duration, error) {
			return ob, time.Millisecond, nil
		}}}
		for _, port := range []int{443, 8443} {
			n.Port = port
			if _, ok := s.checkNodeRoute(t.Context(), n, "192.0.2.1"); ok != (port == 443) {
				t.Errorf("unexpected result %v for port %d, %s", ok, port, settings)
			}
		}
	}
}
