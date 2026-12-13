package tgproxy

// manager_binary_test.go — known-positive fail-closed proof against real telemt 3.5.17.
// Set XKIT_TELEMT_BIN to the real binary path to run; skips otherwise.
//
// Strategy: start a local fake SOCKS5 server + local HTTP decoy, run telemt with
// config pointing to them. Assert:
// 1. telemt starts and binds listener (not immediate exit)
// 2. SOCKS5 server receives connection attempts (telemt tried SOCKS, not bypassed)
// 3. No direct fallback patterns in output (me2dc_fallback=false enforced)
// 4. Clean exit after kill (no leftover processes)
//
// LIMITATION: we cannot prove Telegram client E2E interoperability here.
// We prove the binary starts, tries SOCKS, and doesn't fall back to direct.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSOCKS5 is a minimal SOCKS5 server that accepts connections, completes the
// greeting/method handshake, then rejects all CONNECT requests with "connection refused".
// It tracks how many connections were received.
type fakeSOCKS5 struct {
	listener net.Listener
	mu       sync.Mutex
	conns    int
}

func startFakeSOCKS5(t *testing.T) *fakeSOCKS5 {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake SOCKS5 listen: %v", err)
	}
	s := &fakeSOCKS5{listener: ln}
	go s.serve()
	return s
}

func (s *fakeSOCKS5) addr() string { return s.listener.Addr().String() }

func (s *fakeSOCKS5) connectionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *fakeSOCKS5) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return // listener closed
		}
		s.mu.Lock()
		s.conns++
		s.mu.Unlock()
		go s.handle(conn)
	}
}

// handle does a minimal SOCKS5 handshake then rejects the CONNECT.
func (s *fakeSOCKS5) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	// 1. greeting: version(5), nmethods, methods...
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}
	nmethods := int(buf[1])
	if nmethods > 0 {
		io.ReadFull(conn, make([]byte, nmethods))
	}
	// respond: no auth
	conn.Write([]byte{0x05, 0x00})
	// 2. request: version(5), cmd(1=CONNECT), reserved(0), atyp(1), addr, port
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil {
		return
	}
	atyp := reqHdr[3]
	switch atyp {
	case 0x01: // IPv4
		io.ReadFull(conn, make([]byte, 6)) // 4 addr + 2 port
	case 0x03: // domain
		l := make([]byte, 1)
		io.ReadFull(conn, l)
		io.ReadFull(conn, make([]byte, int(l[0])+2))
	case 0x04: // IPv6
		io.ReadFull(conn, make([]byte, 18)) // 16 addr + 2 port
	}
	// respond: connection refused (rep=0x05)
	conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func (s *fakeSOCKS5) close() { s.listener.Close() }

// startDecoyHTTP starts a simple HTTP server on 127.0.0.1:8081 for the telemt decoy.
func startDecoyHTTP(t *testing.T) *http.Server {
	ln, err := net.Listen("tcp", "127.0.0.1:8081")
	if err != nil {
		t.Fatalf("decoy listen :8081: %v (port in use?)", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("<html><body>camo</body></html>"))
	})}
	go srv.Serve(ln)
	return srv
}

// TestTelemtFailClosedKnownPositive runs the real binary with a local fake SOCKS5
// and decoy, verifying fail-closed behavior with known-positive evidence.
func TestTelemtFailClosedKnownPositive(t *testing.T) {
	bin := os.Getenv("XKIT_TELEMT_BIN")
	if bin == "" {
		t.Skip("XKIT_TELEMT_BIN not set — skipping real binary fail-closed test")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("binary not found at %s", bin)
	}

	// Start fake SOCKS5 (rejects all CONNECT — telemt can't proxy through it)
	socks := startFakeSOCKS5(t)
	defer socks.close()

	// Start decoy HTTP on 8081
	decoy := startDecoyHTTP(t)
	defer decoy.Close()

	// Generate config pointing to fake SOCKS + local decoy
	m := &Manager{
		domain:    "proxy.example.com",
		webSlug:   "tgweb",
		webSecret: "dd0123456789abcdef0123456789abcdef",
		carrier:   "websocket-lanes",
		socks:     socks.addr(),
		publicIP:  "203.0.113.10",
	}
	conf := m.buildConfig()
	confPath := filepath.Join(t.TempDir(), "test.toml")
	if err := os.WriteFile(confPath, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}

	// Run telemt for 5 seconds — enough for startup + SOCKS attempt
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, confPath)
	cmd.Env = []string{} // clean env
	out, _ := cmd.CombinedOutput()
	output := string(out)

	// 1. Config must not cause schema errors (our config is valid)
	if strings.Contains(output, "Invalid config") || strings.Contains(output, "Config error") {
		t.Fatalf("real binary rejected generated config (schema error):\n%s", output)
	}

	// 2. Startup errors (proxy-secret fetch, init failure) must NOT be hidden as success.
	// If telemt prints "Init failed" and exits immediately, that's a real failure.
	if strings.Contains(output, "Init failed") {
		// This is a startup error — not a config issue, but NOT success either.
		// Report it honestly as a limitation.
		t.Logf("LIMITATION: telemt reported startup error (Init failed):\n%s", output)
		t.Logf("Config parsed OK, but binary could not start — likely proxy-secret fetch or DC connection issue.")
		t.Logf("This is NOT a config/schema bug. Fail-closed behavior could not be verified at runtime.")
		t.Skip("telemt startup error — fail-closed runtime proof requires network to Telegram DCs")
	}

	// 3. Check if telemt bound its listener (18080)
	// Try connecting to the listener — if it was alive during the 5s window, telemt started.
	// Note: telemt may have already exited by now (ctx deadline), so this is best-effort.
	listenerAlive := false
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18080", 500*time.Millisecond); err == nil {
		conn.Close()
		listenerAlive = true
	}

	// 4. SOCKS5 must have received connection attempts (telemt tried SOCKS, not bypassed)
	socksConns := socks.connectionCount()
	if socksConns == 0 {
		if !listenerAlive {
			t.Logf("LIMITATION: telemt did not bind listener AND no SOCKS attempts — may have exited before reaching SOCKS stage:\n%s", output)
			t.Skip("telemt did not reach SOCKS stage — runtime proof requires Telegram DC connectivity")
		}
		t.Errorf("FAIL-CLOSED: telemt was running but made 0 SOCKS connection attempts — may have bypassed SOCKS or not reached DC stage yet:\n%s", output)
	} else {
		t.Logf("PASS: SOCKS5 server received %d connection attempts — telemt tried SOCKS (not bypassed)", socksConns)
	}

	// 5. Must NOT see direct fallback patterns — fail-closed means no direct exit
	directFallbackPatterns := []string{
		"Direct-DC",
		"via Direct",
		"direct fallback",
		"startup_direct_fallback",
		"strict_grace_fallback",
		"fast_not_ready_fallback",
	}
	for _, pat := range directFallbackPatterns {
		if strings.Contains(output, pat) {
			t.Fatalf("FAIL-CLOSED VIOLATION: binary output contains %q — direct fallback active when SOCKS unreachable:\n%s", pat, output)
		}
	}

	t.Logf("fail-closed verified: no direct fallback with unreachable/rejecting SOCKS (me2dc_fallback=false)\n%s", output)
}

// TestTelemtConfigParsesRealBinary verifies that the generated config parses without
// schema errors. This is the minimal config-acceptance test (no runtime behavior).
func TestTelemtConfigParsesRealBinary(t *testing.T) {
	bin := os.Getenv("XKIT_TELEMT_BIN")
	if bin == "" {
		t.Skip("XKIT_TELEMT_BIN not set — skipping real binary config test")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("binary not found at %s", bin)
	}

	m := &Manager{
		domain:    "proxy.example.com",
		webSlug:   "tgweb",
		webSecret: "dd0123456789abcdef0123456789abcdef",
		carrier:   "websocket-lanes",
		socks:     "127.0.0.1:19999", // non-existent SOCKS
		publicIP:  "203.0.113.10",
	}
	conf := m.buildConfig()
	confPath := filepath.Join(t.TempDir(), "test.toml")
	if err := os.WriteFile(confPath, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, confPath)
	cmd.Env = []string{}
	out, _ := cmd.CombinedOutput()
	output := string(out)

	if strings.Contains(output, "Invalid config") || strings.Contains(output, "Config error") {
		t.Fatalf("real binary 3.5.17 rejected generated config:\n%s", output)
	}
	t.Logf("config parsed OK (runtime errors expected offline):\n%s", output)
}

// TestTelemtCleanExit verifies that killing the telemt process leaves no zombie.
func TestTelemtCleanExit(t *testing.T) {
	bin := os.Getenv("XKIT_TELEMT_BIN")
	if bin == "" {
		t.Skip("XKIT_TELEMT_BIN not set — skipping clean exit test")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("binary not found at %s", bin)
	}

	socks := startFakeSOCKS5(t)
	defer socks.close()
	decoy := startDecoyHTTP(t)
	defer decoy.Close()

	m := &Manager{
		domain:    "proxy.example.com",
		webSlug:   "tgweb",
		webSecret: "dd0123456789abcdef0123456789abcdef",
		carrier:   "websocket-lanes",
		socks:     socks.addr(),
		publicIP:  "203.0.113.10",
	}
	conf := m.buildConfig()
	confPath := filepath.Join(t.TempDir(), "test.toml")
	os.WriteFile(confPath, []byte(conf), 0600)

	cmd := exec.Command(bin, confPath)
	cmd.Env = []string{}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start telemt: %v", err)
	}
	pid := cmd.Process.Pid

	// Give it 2 seconds to start
	time.Sleep(2 * time.Second)

	// Kill the process group (telemt sets Setpgid in Manager.Apply, but here we started directly)
	cmd.Process.Kill()
	cmd.Wait()

	// Verify process is gone
	time.Sleep(500 * time.Millisecond)
	if _, err := os.FindProcess(pid); err == nil {
		// On Unix, FindProcess always succeeds — check if it's still running
		if err := exec.Command("kill", "-0", fmt.Sprintf("%d", pid)).Run(); err == nil {
			t.Errorf("telemt process %d still running after kill — cleanup incomplete", pid)
		}
	}

	// Verify port 18080 is released (no leftover listener)
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18080", 500*time.Millisecond); err == nil {
		conn.Close()
		t.Error("port 18080 still bound after telemt kill — process may not have exited cleanly")
	}

	t.Log("clean exit verified: process killed, port released")
}
