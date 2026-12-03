package api

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
)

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

	started := time.Now()
	ok, _ := srv.probeAWGCascade(nodeID)
	if !ok {
		t.Fatal("SOCKS handshake живого каскада не прошёл")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("SOCKS-проба не ограничена коротким таймаутом")
	}
	ln.Close()
	if ok, _ := srv.probeAWGCascade(nodeID); ok {
		t.Fatal("закрытый SOCKS listener считается живым")
	}
}
