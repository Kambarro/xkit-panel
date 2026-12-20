// Command awgprobe runs a single disposable userspace AWG endpoint. No routing,
// system TUN, persistent keys, agent API, connection to the internet or NAT.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/kambarro/xkit-panel/internal/amnezia"
)

func main() {
	time.AfterFunc(38*time.Second, func() { os.Exit(1) })
	if err := serve(); err != nil {
		os.Exit(1)
	}
}

func serve() error {
	var cfg struct {
		Port             int
		Params           amnezia.AWGParams
		Peer, Key, Nonce string
		Size             int
	}
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&cfg); err != nil {
		return err
	}
	if cfg.Port < 1024 || cfg.Port > 65535 || cfg.Size < 0 || cfg.Size > 16<<20 || len(cfg.Nonce) != 32 || cfg.Params.MTU < 576 || cfg.Params.MTU > 9000 {
		return fmt.Errorf("invalid probe")
	}
	srv, err := amnezia.NewServer(amnezia.ServerConfig{Port: cfg.Port, PrivKey: cfg.Key, Params: cfg.Params})
	if err != nil {
		return err
	}
	ip := netip.MustParseAddr("10.9.0.1")
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, cfg.Params.MTU)
	if err != nil {
		return err
	}
	if err = srv.StartUserspace(dev, []amnezia.Peer{{PublicKey: cfg.Peer, Address: "10.9.0.2"}}); err != nil {
		return err
	}
	defer srv.Stop()
	ln, err := stack.ListenTCP(&net.TCPAddr{IP: ip.AsSlice(), Port: 8080})
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println("ready")
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(28 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(conn, 4096)))
	if err != nil {
		return err
	}
	defer req.Body.Close()
	if req.Method != "GET" || req.URL.Path != "/"+cfg.Nonce {
		return fmt.Errorf("unexpected request")
	}
	if err = writeReply(conn, cfg.Nonce, cfg.Size); err != nil {
		return err
	}
	// Do not tear down the device while the last TCP window is in flight.
	var buf [1]byte
	conn.Read(buf[:])
	return nil
}

func writeReply(conn io.Writer, nonce string, size int) error {
	if size == 0 {
		_, err := fmt.Fprintf(conn, "HTTP/1.1 204 No Content\r\nX-Probe: %s\r\nConnection: close\r\n\r\n", nonce)
		return err
	}
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nX-Probe: %s\r\nConnection: close\r\n\r\n", size, nonce); err != nil {
		return err
	}
	block := make([]byte, 65536)
	if _, err := rand.Read(block); err != nil {
		return err
	}
	for left := size; left > 0; {
		n, e := conn.Write(block[:min(left, len(block))])
		if e != nil {
			return e
		}
		left -= n
	}
	return nil
}
