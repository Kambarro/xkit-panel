package nodesapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestFullNodeCheck(t *testing.T) {
	st := provisionFixture(t, `
printf '%s\n' call >> "$TRACE"
case "$*" in *'StrictHostKeyChecking=yes'*'ufw status'*) printf 'ufw=Status: %s\n' "$STATUS";; esac
printf 'xray\nport\nconfig\nagent\ndisk=17\nntp\ncert\nsecret-output\n'
`)
	t.Setenv("STATUS", "inactive")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	n := store.Node{ID: "fixture", Host: "127.0.0.1", SSHPort: 23567, Port: ln.Addr().(*net.TCPAddr).Port, Tunnel: "ws-tls", Enabled: true}
	if err = st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/nodes/check?id=fixture&full=1", nil)
	w := httptest.NewRecorder()
	New(st).Check(w, r)
	var resp struct {
		ID            string
		Healthy       bool
		Passed, Total int
		Checks        []struct {
			Name, Detail string
			OK           bool
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.ID != n.ID || resp.Total != len(resp.Checks) || resp.Healthy || resp.Total == 0 {
		t.Fatal(w.Body.String())
	}
	if calls, _ := os.ReadFile(os.Getenv("TRACE")); string(calls) != "call\n" {
		t.Error("expected one SSH call, got", len(strings.Fields(string(calls))))
	}
	if strings.Contains(w.Body.String(), "secret-output") {
		t.Error("exposed remote output")
	}
	failed := map[string]bool{}
	for _, c := range resp.Checks {
		if strings.Contains(c.Name, "nginx") || strings.Contains(c.Name, "CAMO") {
			t.Error("IP-only site check")
		}
		if !c.OK {
			failed[c.Name] = true
		}
	}
	if !strings.Contains(w.Body.String(), `"detail":"Status: inactive"`) {
		t.Error("missing UFW status")
	}
	if !failed["UFW активен"] || !failed["Туннель"] || len(failed) != 2 || resp.Passed != resp.Total-2 {
		t.Error(failed)
	}
	t.Setenv("STATUS", "active")
	w = httptest.NewRecorder()
	New(st).Check(w, httptest.NewRequest("GET", "/api/nodes/check?id=fixture", nil))
	if !strings.Contains(w.Body.String(), `"name":"UFW активен","ok":true`) || !strings.Contains(w.Body.String(), `"name":"Туннель отвечает (проба)","ok":false`) {
		t.Fatal(w.Body.String())
	}
}

func TestLegacyNodeCheckUDP(t *testing.T) {
	st := provisionFixture(t, `
case "$*" in *'ss -Hln -u '*) printf 'xray\nport\nconfig\nagent\ndisk=17\nntp\ncert\nufw=Status: active\n';; esac
`)
	server := httptest.NewTLSServer(nil) // TCP/TLS must not mask a failed UDP probe.
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	for _, tr := range []string{"hy2", "hysteria2", "awg"} {
		n := store.Node{ID: tr, Host: "127.0.0.1", Port: port, Tunnel: tr, Enabled: true}
		if tr == "awg" {
			n.Tunnel, n.Port = "tcp-reality", 443
		}
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
		if tr == "awg" {
			if err := st.UpsertAWGCascade(store.AWGCascade{NodeID: n.ID, Port: port, Enabled: true}); err != nil {
				t.Fatal(err)
			}
		}
		for _, want := range []bool{true, false} {
			a := New(st)
			calls := 0
			a.CheckRoute = func(_ context.Context, got store.Node, ip string) (time.Duration, bool) {
				calls++
				if got.Tunnel != tr || got.Port != port || ip != n.Host {
					t.Fatal("wrong UDP route", tr)
				}
				return time.Millisecond, want
			}
			w := httptest.NewRecorder()
			a.Check(w, httptest.NewRequest("GET", "/api/nodes/check?id="+n.ID, nil))
			var resp struct{ Healthy bool }
			if json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Healthy != want || calls != 1 || strings.Contains(w.Body.String(), `"full":`) {
				t.Errorf("%s: healthy=%v want %v, probes=%d", tr, resp.Healthy, want, calls)
			}
		}
	}
}

func TestFullNodeCheckSiteUnavailable(t *testing.T) {
	st := provisionFixture(t, `
for cmd do :; done
/bin/sh -n -c "$cmd" || exit 1
case "$*" in
 *"'site.invalid' check local-tls"*) echo shared >>"$TRACE";;
 *'xkit-node-camo.conf'*"'site.invalid' check"*) echo standalone >>"$TRACE"; echo site;;
esac
`)
	resolve := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
	}
	n := store.Node{ID: "fixture", Host: "site.invalid", Tunnel: "tcp-reality", Port: 443, TunnelCfg: `{"siteName":"site.invalid"}`, Enabled: true}
	for _, port := range []int{443, 8443} {
		if port != 443 {
			n.Port, n.TunnelCfg = port, "{}"
		}
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		New(st).checkNode(w, httptest.NewRequest("GET", "/api/nodes/check?id=fixture&full=1", nil), resolve)
		if !strings.Contains(w.Body.String(), `"name":"HTTPS CAMO","ok":false`) {
			t.Fatal(w.Body.String())
		}
	}
	if trace, _ := os.ReadFile(os.Getenv("TRACE")); string(trace) != "shared\nstandalone\n" {
		t.Error("expected one CAMO check per request")
	}
}
