package balancer

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestProbeCancelInFlight(t *testing.T) {
	for _, tunnel := range []string{"reality", "hysteria2"} {
		t.Run(tunnel, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var port int
			var tcp *net.TCPListener
			var udp *net.UDPConn
			var err error
			if tunnel == "reality" {
				tcp, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer tcp.Close()
				port = tcp.Addr().(*net.TCPAddr).Port
			} else {
				udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				port = udp.LocalAddr().(*net.UDPAddr).Port
			}
			ctrl := new(Controller)
			// Exercise cancellation with real transport I/O, not the removed UDP heuristic.
			ctrl.SetPathProbe(func(ctx context.Context, n store.Node) (bool, bool, float64) {
				network := "tcp4"
				if udp != nil {
					network = "udp4"
				}
				conn, e := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(n.Host, strconv.Itoa(n.Port)))
				if e != nil {
					return false, false, 0
				}
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				if _, e = conn.Write([]byte("fixture")); e != nil {
					return false, false, 0
				}
				_, e = conn.Read(make([]byte, 1))
				return true, e == nil, 1
			})
			results := ctrl.probeResults(ctx, []store.Node{{Host: "127.0.0.1", Port: port, Tunnel: tunnel}}, nil, 1)
			var b [1]byte
			deadline := time.Now().Add(2 * time.Second)
			if tcp != nil {
				tcp.SetDeadline(deadline)
				peer, err := tcp.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				peer.SetReadDeadline(deadline)
				_, err = peer.Read(b[:])
				if err != nil {
					t.Fatal(err)
				}
			} else {
				udp.SetReadDeadline(deadline)
				if _, _, err := udp.ReadFromUDP(b[:]); err != nil {
					t.Fatal(err)
				}
			}
			// The peer saw a test payload. Keep silent so only cancellation wakes the probe.
			time.Sleep(100 * time.Millisecond)
			start := time.Now()
			cancel()
			for r := range results {
				t.Errorf("cancelled probe published %+v", r)
			}
			elapsed := time.Since(start)
			t.Logf("cancel to worker exit: %v", elapsed)
			if elapsed > 400*time.Millisecond {
				t.Errorf("worker waited for transport timeout")
			}
			if tcp != nil {
				tcp.SetDeadline(time.Now().Add(50 * time.Millisecond))
				peer, err := tcp.Accept()
				if err == nil {
					peer.Close()
					t.Error("TCP fallback dialed after cancellation")
				} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					t.Fatal(err)
				}
			}
		})
	}
}
