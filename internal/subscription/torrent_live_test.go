package subscription

import (
	"encoding/json"
	"fmt"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// No peer or tracker: the same local listener receives either a synthetic
// handshake or a control payload. Check the actual Xray dispatch log too.
func TestTorrentHandshakeLive(t *testing.T) {
	bin := findXrayBinary(t)
	if bin == "" {
		t.Skip("Xray missing")
	}
	asset := writeAFClientGeoSub(t)
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			_, extra := PrependOwner(AntifilterRules{BlockTorrent: enabled}, nil, nil)
			raw := XrayJSONProfiles([]string{afTestLink}, extra)
			var cfg map[string]any
			if e := json.Unmarshal([]byte(raw), &cfg); e != nil {
				t.Fatal(e)
			}
			port := freePortSub(t)
			cfg["inbounds"].([]any)[0].(map[string]any)["port"] = port
			access := filepath.Join(t.TempDir(), "access.log")
			cfg["log"] = map[string]any{"access": access, "loglevel": "warning"}
			body, e := json.Marshal(cfg)
			if e != nil {
				t.Fatal(e)
			}
			proc := startClientSubAsset(t, bin, string(body), asset)
			defer proc.kill()
			waitTCPSub(t, port)
			d, e := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), nil, &net.Dialer{Timeout: time.Second})
			if e != nil {
				t.Fatal(e)
			}
			for _, bt := range []bool{false, true} {
				ln, e := net.Listen("tcp4", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				defer ln.Close()
				received := make(chan bool, 1)
				go func() {
					c, e := ln.Accept()
					if e != nil {
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(time.Second))
					_, e = io.ReadFull(c, make([]byte, 68))
					received <- e == nil
					c.Write([]byte("OK"))
				}()
				c, e := d.Dial("tcp", ln.Addr().String())
				if e != nil {
					t.Fatal(e)
				}
				c.SetDeadline(time.Now().Add(2 * time.Second))
				msg := make([]byte, 68)
				if bt {
					copy(msg, "\x13BitTorrent protocol")
				} else {
					copy(msg, "ordinary control data")
				}
				if _, e = c.Write(msg); e != nil {
					t.Fatal(e)
				}
				reply := make([]byte, 2)
				_, e = io.ReadFull(c, reply)
				c.Close()
				data, _ := os.ReadFile(access)
				if bt && enabled {
					// Xray writes the access record asynchronously after closing the SOCKS stream.
					for deadline := time.Now().Add(time.Second); !strings.Contains(string(data), ln.Addr().String()+" [socks -> block]") && time.Now().Before(deadline); {
						time.Sleep(10 * time.Millisecond)
						data, _ = os.ReadFile(access)
					}
					if e == nil || !strings.Contains(string(data), ln.Addr().String()+" [socks -> block]") {
						t.Fatalf("no confirmed rejection: %s %s", data, proc.log())
					}
					select {
					case <-received:
						t.Fatal("payload reached target")
					default:
					}
				} else if e != nil || string(reply) != "OK" {
					t.Fatalf("control failed: %v %s %s", e, data, proc.log())
				}
			}
		})
	}
}
