package nodesapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// The path-check runner trusts just the first host. Give a separate test
// process all three SANs without changing system trust or the other tests' roots.
func TestPathCheckCascade(t *testing.T) {
	if os.Getenv("XKIT_PATH_NETNS") != "yes" {
		t.Skip("run scripts/test-path-check.sh")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not isolated")
	}
	if os.Getenv("XKIT_CASCADE_CHILD") == "" {
		dir := t.TempDir()
		if err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", dir+"/key", "-out", dir+"/cert", "-subj", "/CN=fixture", "-addext", "subjectAltName=DNS:connectivitycheck.gstatic.com,DNS:cp.cloudflare.com,DNS:detectportal.firefox.com").Run(); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.v", "-test.run", "^TestPathCheckCascade$", "-test.timeout=45s")
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+dir+"/cert", "XKIT_CASCADE_CHILD="+dir)
		out, err := cmd.CombinedOutput()
		t.Log(string(out))
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := os.Getenv("XKIT_CASCADE_CHILD")
	cert, err := tls.LoadX509KeyPair(dir+"/cert", dir+"/key")
	if err != nil {
		t.Fatal(err)
	}
	var hits [3]atomic.Int32
	var firefoxBody atomic.Value
	firefoxBody.Store("success\n")
	var targets [3]string
	for i, host := range []string{"connectivitycheck.gstatic.com", "cp.cloudflare.com", "detectportal.firefox.com"} {
		target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := "/generate_204"
			if i == 2 {
				path = "/success.txt"
			}
			if r.Host != host || r.TLS.ServerName != host || r.RequestURI != path || r.Method != "GET" || r.UserAgent() != "" {
				t.Error("unexpected probe request")
			}
			hits[i].Add(1)
			if i == 2 {
				fmt.Fprint(w, firefoxBody.Load().(string))
				return
			}
			if i == 0 {
				http.Redirect(w, r, "https://cp.cloudflare.com/generate_204", 302)
				return
			}
			w.WriteHeader(204)
		}))
		target.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		target.StartTLS()
		defer target.Close()
		targets[i] = target.Listener.Addr().String()
		elapsed, err := CheckCascadeHTTPS(t.Context(), CascadeAttempt{Target: i}, func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != host+":443" {
				t.Fatal("wrong host")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", targets[i])
		})
		if (err == nil) != (i != 0) || (elapsed > 0) != (i != 0) || hits[i].Load() != 1 {
			t.Fatal("HTTPS dial contract", i, elapsed, err)
		}
	}
	for _, bad := range []string{"", "success", "success\nmore", "<html>login</html>"} {
		firefoxBody.Store(bad)
		d, err := CheckCascadeHTTPS(t.Context(), CascadeAttempt{Target: 2}, func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", targets[2])
		})
		if err == nil || d != 0 || errors.Is(err, ErrProbeUnavailable) {
			t.Fatal("wrong fallback content accepted", d, err)
		}
	}
	firefoxBody.Store("success\n")
	t.Run("udp", func(t *testing.T) { cascadeLoss(t, targets) })
	for _, kind := range []tunnel.Transport{tunnel.Hysteria2, tunnel.WSTLS, tunnel.GRPCTLS, tunnel.TCPReality, tunnel.XHTTPReality} {
		t.Run(string(kind), func(t *testing.T) {
			ob, port := cascadeNode(t, kind, targets)
			key := sha256.Sum256(cascadeOutbound(ob, port))
			t.Cleanup(func() { cascadeWorkers.cleanupWorker(t, key) })
			a, b := hits[0].Load(), hits[1].Load()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if d, e := CheckCascade(ctx, ob, port, CascadeAttempt{Target: 0}, false); d != 0 || e == nil || errors.Is(e, ErrProbeUnavailable) || hits[0].Load() != a+1 || hits[1].Load() != b {
				t.Fatal("first target must fail without redirect", d, e)
			}
			first := cascadeWorkers.get(t, key)
			if d, e := CheckCascade(ctx, ob, port, CascadeAttempt{Target: 1}, false); d <= 0 || e != nil || hits[0].Load() != a+1 || hits[1].Load() != b+1 {
				t.Fatal("second target must succeed independently", d, e)
			}
			if next := cascadeWorkers.get(t, key); next != first || first.exited() {
				t.Fatal("worker was not reused")
			}
			if kind == tunnel.Hysteria2 {
				if _, e := CheckCascade(ctx, ob, port, CascadeAttempt{Target: 1}, true); e != nil || !first.exited() {
					t.Fatal("fresh transport not established", e)
				}
				if _, e := os.Stat(first.dir); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("socket left behind")
				}
			}
			before := hits[2].Load()
			if d, e := CheckCascade(ctx, ob, port, CascadeAttempt{Target: 0, Fallback: true}, true); d <= 0 || e != nil || hits[2].Load() != before+1 {
				t.Fatal("third target through same outbound", d, e)
			}
		})
	}
}

func cascadeNode(t *testing.T, kind tunnel.Transport, targets [3]string) (map[string]any, int) {
	t.Helper()
	port, err := FreeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := exec.Command("/usr/local/bin/xray", "x25519").Output()
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := ParseX25519(string(keys))
	p := tunnel.Params{Host: "127.0.0.2", Port: port, Transport: kind, SNI: "probe.invalid", UUID: "11111111-2222-4333-8444-555555555555", PrivateKey: priv, PublicKey: pub, ShortID: "11223344", Hy2Pass: "fixture", Hy2Obfs: "fixture-mask"}
	in, err := p.NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	in["listen"] = p.Host
	ob, err := p.MasterOutbound("node")
	if err != nil {
		t.Fatal(err)
	}
	if kind != tunnel.TCPReality && kind != tunnel.XHTTPReality {
		pin, err := probeTLS(in, p.SNI)
		if err != nil {
			t.Fatal(err)
		}
		ob["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["pinnedPeerCertSha256"] = pin
	}
	// The node accepts only the expected host:port and sends each to a separate
	// TLS server, so changing only the Host header cannot fake the second path.
	out := []any{map[string]any{"protocol": "blackhole"}}
	var rules []any
	for i, host := range []string{"connectivitycheck.gstatic.com", "cp.cloudflare.com", "detectportal.firefox.com"} {
		rules = append(rules, map[string]any{"type": "field", "domain": []string{"full:" + host}, "port": "443", "outboundTag": host})
		out = append(out, map[string]any{"tag": host, "protocol": "freedom", "settings": map[string]any{"redirect": targets[i], "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}})
	}
	config, err := json.Marshal(map[string]any{"inbounds": []any{in}, "outbounds": out, "routing": map[string]any{"rules": rules}})
	if err != nil {
		t.Fatal(err)
	}
	node := exec.Command("/usr/local/bin/xray", "run", "-config", "stdin:")
	node.Stdin = bytes.NewReader(config)
	if err = node.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Process.Kill(); node.Wait() })
	time.Sleep(150 * time.Millisecond)
	return ob, port
}

func (p *cascadePool) cleanupWorker(t *testing.T, key [32]byte) {
	t.Helper()
	p.mu.Lock()
	var retired <-chan struct{}
	if p.workers[key] != nil {
		retired = p.remove(key)
	}
	p.mu.Unlock()
	if retired != nil {
		select {
		case <-retired:
		case <-time.After(2 * time.Second):
			t.Fatal("worker cleanup stalled")
		}
	}
}

func (p *cascadePool) get(t *testing.T, key [32]byte) *cascadeWorker {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if w := p.workers[key]; w != nil {
		return w
	}
	t.Fatal("missing worker")
	return nil
}

// A real QUIC exchange, with a transparent packet relay in front of Xray.
// Count both directions once each (UDP payload, not IP or loopback framing).
func cascadeLoss(t *testing.T, targets [3]string) {
	ob, port := cascadeNode(t, tunnel.Hysteria2, targets)
	node := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), uint16(port))
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	endpoint := ob["settings"].(map[string]any)
	port = relay.LocalAddr().(*net.UDPAddr).Port
	endpoint["address"], endpoint["port"] = "127.0.0.1", port
	const (
		up      = 1
		down    = 2
		partial = 4
	)
	var mode atomic.Int32
	var traffic, lostUp, lostDown atomic.Int64
	go func() {
		var buf [65536]byte
		var client netip.AddrPort
		packets := 0
		for {
			n, from, err := relay.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			m := mode.Load()
			packets++
			to := node
			if from == node {
				to = client
				if m&down != 0 || m == partial && packets%7 == 0 {
					lostDown.Add(1)
					continue
				}
			} else {
				client = from
				if m&up != 0 || m == partial && packets%7 == 0 {
					lostUp.Add(1)
					continue
				}
			}
			traffic.Add(int64(n))
			relay.WriteToUDPAddrPort(buf[:n], to)
		}
	}()
	raw := cascadeOutbound(ob, port)
	key := sha256.Sum256(raw)
	p := cascadePool{limit: 1, ttl: time.Minute}
	cleanup := func() { p.cleanupWorker(t, key) }
	defer cleanup()
	for _, fresh := range []bool{true, false} {
		before := traffic.Load()
		cpu := childCPU(t)
		start := time.Now()
		const runs = 12
		for range runs {
			if _, err := p.probe(t.Context(), raw, CascadeAttempt{Target: 1}, fresh); err != nil {
				t.Fatal(err)
			}
		}
		wall := time.Since(start)
		stats, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", p.get(t, key).process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		var ram []string
		for _, s := range strings.Split(string(stats), "\n") {
			if strings.HasPrefix(s, "Pss:") || strings.HasPrefix(s, "Rss:") {
				ram = append(ram, strings.Join(strings.Fields(s), " "))
			}
		}
		cleanup()
		t.Logf("fresh=%v n=%d wall/op=%v Xray CPU/op=%v UDP bytes/op=%d %v", fresh, runs, wall/runs, (childCPU(t)-cpu)/runs, (traffic.Load()-before)/runs, ram)
	}
	mode.Store(partial)
	if _, err := p.probe(t.Context(), raw, CascadeAttempt{Target: 1}, false); err != nil || lostUp.Load()+lostDown.Load() == 0 {
		t.Fatal("partial loss", err)
	}
	t.Logf("every seventh packet lost: up=%d down=%d", lostUp.Load(), lostDown.Load())
	for _, m := range []int32{up, down, up | down} {
		mode.Store(0)
		if _, err := p.probe(t.Context(), raw, CascadeAttempt{Target: 1}, true); err != nil {
			t.Fatal("recovery", err)
		}
		a, b := lostUp.Load(), lostDown.Load()
		mode.Store(m)
		ctx, cancel := context.WithTimeout(t.Context(), 650*time.Millisecond)
		elapsed, err := p.probe(ctx, raw, CascadeAttempt{Target: 1}, false)
		cancel()
		if elapsed != 0 || err == nil || errors.Is(err, ErrProbeUnavailable) {
			t.Fatal("missed UDP outage", m, elapsed, err)
		}
		t.Logf("loss=%d dropped up=%d down=%d: %v", m, lostUp.Load()-a, lostDown.Load()-b, err)
		if m&up != 0 && lostUp.Load() == a || m == down && lostDown.Load() == b {
			t.Fatal("no packet dropped")
		}
	}
	mode.Store(0)
	if _, err := p.probe(t.Context(), raw, CascadeAttempt{Target: 1}, false); err != nil {
		t.Fatal(err)
	}
	local := p.get(t, key)
	mode.Store(up | down)
	done := make(chan error, 1)
	go func() { _, e := p.probe(t.Context(), raw, CascadeAttempt{Target: 1}, false); done <- e }()
	time.Sleep(80 * time.Millisecond)
	if err := local.process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrProbeUnavailable) {
		t.Error("local Xray crash became network failure", err)
	}
	mode.Store(0)
	p.ttl = 400 * time.Millisecond
	if _, err := p.probe(t.Context(), raw, CascadeAttempt{Target: 1}, false); err != nil {
		t.Fatal(err)
	}
	w := p.get(t, key)
	select {
	case <-w.done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle worker survived TTL")
	}
	// Process exit and removal of its socket directory are separate events.
	p.mu.Lock()
	retired := w.retired
	p.mu.Unlock()
	select {
	case <-retired:
	case <-time.After(2 * time.Second):
		t.Fatal("TTL cleanup stalled")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, e := os.Stat(w.dir); len(p.workers) != 0 || !errors.Is(e, os.ErrNotExist) {
		t.Fatal("TTL cleanup failed")
	}
}

func childCPU(t *testing.T) time.Duration {
	var r syscall.Rusage
	if e := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &r); e != nil {
		t.Fatal(e)
	}
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}
