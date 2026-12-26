package api

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const legacyPathSettings = `{"vnext":[{"address":"mgmt.example","port":443,"users":[{"id":"user","encryption":"none","flow":""}]}]}`
const flatPathSettings = `{"address":"mgmt.example","port":443,"id":"user","encryption":"none","flow":""}`

func TestPathOutboundDoesNotChangeManagement(t *testing.T) {
	for _, settings := range []string{legacyPathSettings, flatPathSettings} {
		raw := []byte(`{"outbounds":[{"tag":"n","protocol":"vless","settings":` + settings + `,"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"name.example"},"sockopt":{"tcpMaxSeg":1360}}}]}`)
		ob, e := pathOutbound(raw, "n", "2001:db8::1", 1400)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := json.Marshal(ob)
		ep, _ := ob["settings"].(map[string]any)
		if ep["address"] != "2001:db8::1" || ep["id"] != "user" || ep["encryption"] != "none" || ep["flow"] != "" || len(ep) != 5 || !strings.Contains(string(b), `"tcpMaxSeg":1340`) || !strings.Contains(string(b), `"serverName":"name.example"`) || !strings.Contains(string(raw), "mgmt.example") {
			t.Error(string(b))
		}
		if _, err := pathOutbound(raw, "missing", "192.0.2.1", 1400); err == nil {
			t.Fatal("wrong outbound selected")
		}
	}
}

func TestPathOutboundRejectsAmbiguousInput(t *testing.T) {
	for _, fields := range []string{
		`"address":"other",`, `"vnext":null,`, `"users":[],`, `"Port":8443,`, `"port":8443,`, `"ID":"other",`, `"custom":false,`,
	} {
		for _, settings := range []string{legacyPathSettings, flatPathSettings} {
			raw := []byte(`{"outbounds":[{"tag":"n","protocol":"vless","settings":{` + fields + settings[1:] + `,"streamSettings":{"network":"tcp","security":"reality"}}]}`)
			if _, err := pathOutbound(raw, "n", "192.0.2.1", 1400); err == nil {
				t.Errorf("accepted %s", raw)
			}
		}
	}
}

func TestNodePathTransaction(t *testing.T) {
	st, e := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	n := store.Node{ID: "test-pair", Host: "192.0.2.10", Tunnel: "ws-tls", Enabled: true, Port: 443}
	if e = st.UpsertNode(n); e != nil {
		t.Fatal(e)
	}
	s := &Server{store: st}
	calls := 0
	var installed string
	fail := false
	s.pathOps = &pathOperations{
		discover: func(context.Context, string, string) nodesapi.NodePaths {
			return nodesapi.NodePaths{IPv4: nodesapi.AddressPath{Node: n.Host, State: "ready"}, IPv6: nodesapi.AddressPath{Node: "2001:db8::10", State: "ready"}}
		},
		test: func(_ context.Context, _ store.Node, ip string) (map[string]any, time.Duration, error) {
			calls++
			if ip == "2001:db8::10" && fail {
				return nil, 0, errors.New("offline")
			}
			return map[string]any{"ip": ip}, time.Millisecond, nil
		},
		install: func(_ context.Context, id string, ob map[string]any) error {
			if id != n.ID {
				t.Error(id)
			}
			installed, _ = ob["ip"].(string)
			return nil
		},
	}
	if handled, _, _ := s.probeNodePath(t.Context(), n); handled || calls != 0 {
		t.Fatal("legacy changed")
	}
	post := func(mode string) int {
		r := httptest.NewRecorder()
		s.nodePath(r, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"test-pair","mode":"`+mode+`"}`)))
		for deadline := time.Now().Add(time.Second); ; {
			status, _, _, _ := applyJobStatus(n.ID)
			if status != "pending" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timeout")
			}
			time.Sleep(time.Millisecond)
		}
		return r.Code
	}
	if post("garbage") != 400 || post("auto") != 202 {
		t.Fatal("request rejected")
	}
	verify := func(mode, active string) {
		r := httptest.NewRecorder()
		s.nodePath(r, httptest.NewRequest("GET", "/?id="+n.ID, nil))
		var p struct{ Mode, Active string }
		if json.Unmarshal(r.Body.Bytes(), &p) != nil || p.Mode != mode || p.Active != active {
			t.Fatal(r.Body.String())
		}
	}
	verify("auto", "ipv6")
	// An SSH outage must not displace a still functioning data path.
	slot := s.pathSlot(n.ID)
	slot.paths.IPv6 = nodesapi.AddressPath{State: "unknown"}
	if handled, ok, _ := s.probeNodePath(t.Context(), n); !handled || !ok || installed != "2001:db8::10" {
		t.Fatal("SSH failure changed live route", installed)
	}
	slot.paths.IPv6 = nodesapi.AddressPath{Node: "2001:db8::99", State: "unavailable"}
	if _, ok, _ := s.probeNodePath(t.Context(), n); !ok || installed != "2001:db8::10" {
		t.Fatal("last confirmed endpoint lost")
	}
	if q := s.pathQuality(n, slot, time.Now())["ipv6"]; q.Samples != 0 {
		t.Fatal("old endpoint credited to a different address", q)
	}
	slot.paths = s.pathOps.discover(t.Context(), n.ID, n.Host)
	fail = true
	if handled, ok, _ := s.probeNodePath(t.Context(), n); !handled || !ok {
		t.Fatal("same-node failover failed")
	}
	verify("auto", "ipv4")
	if post("ipv6") != 202 {
		t.Fatal("request")
	}
	verify("auto", "ipv4")
	s = &Server{store: st, pathOps: s.pathOps}
	if handled, ok, _ := s.probeNodePath(t.Context(), n); !handled || !ok {
		t.Fatal("restart failed")
	}
	verify("auto", "ipv4")
	fail = false
	if _, err := st.DB().Exec(`CREATE TRIGGER reject_path BEFORE UPDATE ON settings WHEN new.key='node_path_v1:test-pair' BEGIN SELECT RAISE(FAIL,'read only'); END`); err != nil {
		t.Fatal(err)
	}
	if post("ipv6") != 202 || installed != n.Host {
		t.Fatal("runtime rollback", installed)
	}
	verify("auto", "ipv4")
	if _, err := st.DB().Exec(`DROP TRIGGER reject_path`); err != nil {
		t.Fatal(err)
	}
	changed := false
	s.guardNodePath(func(http.ResponseWriter, *http.Request) { changed = true })(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"test-pair"}`)))
	if changed {
		t.Fatal("changed transport during opt-in")
	}
	if post("legacy") != 202 {
		t.Fatal("reset")
	}
	verify("legacy", "legacy")
	if post("optimal") != 202 {
		t.Fatal("optimal rejected")
	}
	verify("optimal", "ipv4")
	r := httptest.NewRecorder()
	s.nodePath(r, httptest.NewRequest("GET", "/?id="+n.ID, nil))
	var data struct {
		Quality map[string]struct{ Samples int }
	}
	if json.Unmarshal(r.Body.Bytes(), &data) != nil || data.Quality["ipv4"].Samples == 0 || data.Quality["ipv6"].Samples == 0 {
		t.Fatal(r.Body.String())
	}
	if pathPingOverhead("2001:db8::1") != 48 || pathPingOverhead("192.0.2.1") != 28 {
		t.Fatal("ICMP headers")
	}
	if s.getNode(n.ID).Host != n.Host {
		t.Fatal("SSH changed")
	}
}
