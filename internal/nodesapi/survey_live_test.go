package nodesapi

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
)

func liveAWGStream(t *testing.T) net.Conn {
	t.Helper()
	cfg, clientCfg, err := awgProbeConfig(1280)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	clientCfg.Endpoint = udp.LocalAddr().String()
	udp.Close()
	srv, err := amnezia.NewServer(amnezia.ServerConfig{Port: port, PrivKey: cfg["key"].(string), Params: clientCfg.Params})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.9.0.1")
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.StartUserspace(dev, []amnezia.Peer{{PublicKey: cfg["peer"].(string), Address: clientCfg.LocalIP}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	ln, err := stack.ListenTCP(&net.TCPAddr{IP: ip.AsSlice(), Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	client, err := amnezia.NewClient(clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Start(clientCfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Stop)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := client.DialTCP(ctx, "10.9.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Only run in a disposable network namespace: the test deliberately exercises
// real Xray and time-limited firewall rules. SSH is replaced by a local pipe.
func TestIsolatedTransportTraffic(t *testing.T) {
	if os.Getenv("XKIT_SURVEY_NETNS") != "yes" {
		t.Skip("requires an isolated loopback namespace")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not a disposable network")
	}
	dir := t.TempDir()
	st, e := store.Open(filepath.Join(dir, "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	ssh := `#!/bin/bash
[[ ${@: -2:1} == root@127.0.0.2 ]] || exit 1
[[ " $* " == *" -p 22 "* && " $* " == *" StrictHostKeyChecking=yes "* ]] || exit 1
export SSH_CONNECTION='127.0.0.1 22345 127.0.0.2 22'
exec bash -c "${!#}"
`
	if e = os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	// Stand-in for the production data plane: one persistent TCP stream via an unrelated Xray.
	echo, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		c, e := echo.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	port, e := FreeTCPPort()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("/usr/local/bin/xray", "run", "-config", "stdin:")
	cmd.Stdin = strings.NewReader(fmt.Sprintf(`{"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":%d,"network":"tcp"}}],"outbounds":[{"protocol":"freedom"}]}`, port, echo.Addr().(*net.TCPAddr).Port))
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(400 * time.Millisecond)
	stream, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer stream.Close()
	awgStream := liveAWGStream(t)
	defer awgStream.Close()
	streams := []net.Conn{stream, awgStream}
	readers := []*bufio.Reader{bufio.NewReader(stream), bufio.NewReader(awgStream)}
	// The first round trip can include an AWG handshake retry.
	streamTimeout := 6 * time.Second
	check := func() {
		t.Helper()
		for i, stream := range streams {
			stream.SetDeadline(time.Now().Add(streamTimeout))
			if _, e = io.WriteString(stream, "live\n"); e != nil {
				t.Fatal(e)
			}
			if got, e := readers[i].ReadString('\n'); e != nil || got != "live\n" {
				t.Fatal("stream interrupted", i, e)
			}
		}
	}
	check()
	streamTimeout = time.Second
	a := New(st)
	a.NewUUID = func() string { return "11111111-2222-4333-8444-555555555555" }
	a.GenKeys = func() (string, string, error) {
		b, e := exec.Command("/usr/local/bin/xray", "x25519").Output()
		priv, pub := ParseX25519(string(b))
		return priv, pub, e
	}
	table := func(name string) string {
		out, e := exec.Command(name, "-S", "INPUT").Output()
		if e != nil {
			t.Fatal(e)
		}
		return string(out)
	}
	rules := func() string { return table("iptables") + table("ip6tables") }
	before := rules()
	const sshHost = "127.0.0.2"
	// Legacy: порт 22 должен прийти из записи ноды, а не из fallback при пустой БД.
	if e := st.UpsertNode(store.Node{ID: "test", Host: sshHost, SSHPort: 22, Port: port, Enabled: true}); e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{"2001:db8:20::1", "2001:db8:20::99"}, {"2001:db8:20::1", "127.0.0.2"}, {"127.0.0.1", "2001:db8:20::2"}, {"2001:db8:20::1", "localhost"}} {
		got := a.probePath(t.Context(), "test", sshHost, port, "ws-tls", pair[0], pair[1])
		if got.OK || !got.Skipped || got.Error == "" || rules() != before {
			t.Fatalf("unavailable path %v: %+v", pair, got)
		}
		check()
	}
	for _, path := range []struct{ master, node string }{{"192.0.2.1", "127.0.0.2"}, {"2001:db8:20::1", "2001:db8:20::2"}} {
		probe := func(ctx context.Context, kind string) SurveyResult {
			return a.probePath(ctx, "test", sshHost, port, kind, path.master, path.node)
		}
		for _, cand := range SurveyCandidates {
			done := make(chan SurveyResult, 1)
			go func() { done <- probe(t.Context(), cand) }()
			var r SurveyResult
		loop:
			for {
				select {
				case r = <-done:
					break loop
				case <-time.After(60 * time.Millisecond):
					check()
				}
			}
			check()
			if rules() != before {
				t.Fatal("firewall residue")
			}
			t.Log(path.node, cand, r.OK, r.Error)
			if r.Skipped || !r.OK || r.DownloadMbps <= 0 {
				t.Errorf("%s: %s", cand, r.Error)
			}
		}
		// Cancel the master while a real listener is open. The remote helper must
		// clean up its own rule and process before the next test.
		for _, kind := range []string{"ws-tls", "awg"} {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan SurveyResult, 1)
			go func() { result <- probe(ctx, kind) }()
			deadline := time.Now().Add(4 * time.Second)
			for rules() == before && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			active := rules()
			cancel()
			src, dst := "127.0.0.1/32", "127.0.0.2/32"
			if path.node == "2001:db8:20::2" {
				src, dst = path.master+"/128", path.node+"/128"
			}
			proto := "tcp"
			if kind == "awg" {
				proto = "udp"
			}
			for _, want := range []string{"-s " + src, "-d " + dst, "-p " + proto, "--dport ", "--datestop ", "xkit-check-", "-j ACCEPT"} {
				if !strings.Contains(active, want) {
					t.Errorf("missing %q in %s", want, active)
				}
			}
			if r := <-result; r.OK {
				t.Fatal("cancelled test reported success")
			}
			for rules() != before && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if rules() != before {
				t.Fatal("firewall residue after cancellation")
			}
			if dirs, _ := filepath.Glob("/var/tmp/xkit-check-*"); len(dirs) > 0 {
				t.Fatal("temporary helper not removed")
			}
			check()
			t.Log(path.node, kind, "cancelled; both live streams and firewall intact")
		}
	}
}
