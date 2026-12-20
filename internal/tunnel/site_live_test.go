package tunnel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestRealitySiteLive(t *testing.T) {
	if os.Getenv("XKIT_SITE_NETNS") != "yes" {
		t.Skip("run scripts/test-site-local.sh")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("requires isolated loopback")
	}
	for _, tr := range []Transport{TCPReality, XHTTPReality} {
		t.Run(string(tr), func(t *testing.T) {
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			p := Params{Transport: tr, Host: "127.0.0.1", Port: 443,
				UUID: "11111111-2222-4333-8444-555555555555", ShortID: "11223344",
				PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()),
				PublicKey:  base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}
			// Use JSON so this test can also run against the pre-migration Params.
			if err := json.Unmarshal([]byte(`{"SiteName":"site.example.org","LegacySNI":true}`), &p); err != nil {
				t.Fatal(err)
			}
			in, err := p.NodeInbound()
			if err != nil {
				t.Fatal(err)
			}
			in["listen"] = p.Host
			// Only traffic leaving the node can reach the fixture from 127.0.0.2.
			allow := map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}
			startSiteXray(t, in, map[string]any{
				"protocol": "freedom", "sendThrough": "127.0.0.2",
				"settings": map[string]any{"finalRules": []any{allow}},
			})
			if err := checkSiteHTTPS(); err != nil {
				t.Fatal(err)
			}
			// Change only the master; both clients must work against this same node.
			t.Run("cloudflare-dns.com", func(t *testing.T) { checkSiteProxy(t, p, "cloudflare-dns.com") })
			if err := json.Unmarshal([]byte(`{"LegacySNI":false}`), &p); err != nil {
				t.Fatal(err)
			}
			t.Run("site.example.org", func(t *testing.T) { checkSiteProxy(t, p, "site.example.org") })
		})
	}
}

func checkSiteHTTPS() error {
	b, err := exec.Command("curl", "-fsS", "--max-time", "4", "--cacert", "/run/ca.pem",
		"--resolve", "site.example.org:443:127.0.0.1", "-w", "%{http_code}", "https://site.example.org/").CombinedOutput()
	if err != nil || string(b) != "<html>local nginx site</html>200" {
		return fmt.Errorf("HTTPS via :443: %v: %q", err, b)
	}
	return nil
}

func checkSiteProxy(t *testing.T, p Params, sni string) {
	t.Helper()
	out, err := p.MasterOutbound("node")
	if err != nil {
		t.Fatal(err)
	}
	rs := out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if rs["serverName"] != sni {
		t.Fatalf("master SNI = %v, want %s", rs["serverName"], sni)
	}
	startSiteXray(t, map[string]any{"listen": p.Host, "port": 1080, "protocol": "socks"}, out)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify the ordinary website while the proxied request is still in flight.
		if err := checkSiteHTTPS(); err != nil {
			t.Error(err)
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprint(w, host, r.URL.Path)
	}))
	defer target.Close()
	proxy := &url.URL{Scheme: "socks5", Host: "127.0.0.1:1080"}
	client := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	resp, err := client.Get(target.URL + "/via-node")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(body) != "127.0.0.2/via-node" {
		t.Fatalf("proxy: %s, %q, %v", resp.Status, body, err)
	}
}

func startSiteXray(t *testing.T, in, out map[string]any) {
	t.Helper()
	cfg, err := json.Marshal(map[string]any{"inbounds": []any{in}, "outbounds": []any{out}})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("xray", "run", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	})
	addr := net.JoinHostPort(in["listen"].(string), fmt.Sprint(in["port"]))
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			conn.Close()
			return
		}
	}
	t.Fatalf("Xray not listening on %s", addr)
}
