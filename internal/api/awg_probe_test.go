package api

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
)

func TestAWGCascadeProbeCancel(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const id = "test-awg-cancel"
	cascadesMu.Lock()
	cascades[id] = &awgCascade{nodeID: id, socksPort: ln.Addr().(*net.TCPAddr).Port, running: true}
	cascadesMu.Unlock()
	defer func() {
		cascadesMu.Lock()
		delete(cascades, id)
		cascadesMu.Unlock()
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan bool, 1)
	go func() {
		ok, _ := (&Server{}).probeAWGCascade(ctx, id)
		result <- ok
	}()
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	cancel() // Leave the SOCKS handshake unanswered.
	select {
	case ok := <-result:
		if ok {
			t.Fatal("cancelled probe reported success")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled probe still waiting for SOCKS reply")
	}
}

func TestAWGCascadeProbeChecksSOCKS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err == nil {
			conn.Write([]byte{5, 0})
		}
	}()

	const nodeID = "node-awg-socks-probe"
	cascadesMu.Lock()
	cascades[nodeID] = &awgCascade{nodeID: nodeID, socksLn: ln, socksPort: ln.Addr().(*net.TCPAddr).Port, running: true}
	cascadesMu.Unlock()
	t.Cleanup(func() {
		cascadesMu.Lock()
		delete(cascades, nodeID)
		cascadesMu.Unlock()
	})
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "vpn.example.com")
	ctrl := balancer.NewController(st, nil)
	srv.SetController(ctrl)
	if ctrl.ProbeAWG == nil {
		t.Fatal("SetController не подключил AWG SOCKS-пробу")
	}

	if ok, d := ctrl.ProbeAWG(t.Context(), nodeID); ok || d != 0 {
		t.Fatal("local-only SOCKS must not be a healthy AWG path")
	}
	started := time.Now()
	ok, _ := srv.probeAWGCascade(t.Context(), nodeID)
	if !ok {
		t.Fatal("SOCKS handshake живого каскада не прошёл")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("SOCKS-проба не ограничена коротким таймаутом")
	}
	ln.Close()
	if ok, _ := srv.probeAWGCascade(t.Context(), nodeID); ok {
		t.Fatal("закрытый SOCKS listener считается живым")
	}
}
