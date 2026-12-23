package nodesapi

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Tests the complete HTTP -> inventory -> SSH -> report path. The temporary
// network gives the two endpoints different route sources on the same lo.
func TestIsolatedAddressAPI(t *testing.T) { checkSurveyAPI(t, "up") }
func TestIsolatedDownSurvey(t *testing.T) { checkSurveyAPI(t, "down") }

func checkSurveyAPI(t *testing.T, health string) {
	if os.Getenv("XKIT_SURVEY_NETNS") != "yes" {
		t.Skip("requires private survey namespace")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not a disposable network")
	}
	if health == "down" {
		for _, missing := range []string{"iptables", "ip6tables"} {
			t.Run("without-"+missing, func(t *testing.T) { runSurveyAPI(t, health, missing) })
		}
	}
	runSurveyAPI(t, health, "")
}

func runSurveyAPI(t *testing.T, health, missing string) {
	dir := t.TempDir()
	st, e := store.Open(filepath.Join(dir, "api.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	id := "dual-api-" + health
	if health == "down" {
		blockWorkingTunnel(t)
	}
	const cfg = `{"sni":"site.example.org"}`
	if e = st.UpsertNode(store.Node{ID: id, Host: "192.0.2.2", SSHPort: 23234, Port: 8443, Tunnel: "ws-tls", TunnelCfg: cfg, Enabled: true, Health: health}); e != nil {
		t.Fatal(e)
	}
	// List only the node address, not the master's addresses on this shared test host.
	ssh := `#!/bin/bash
[[ ${@: -2:1} == root@192.0.2.2 && " $* " == *" -p 23234 "* && " $* " == *" HostKeyAlias=[192.0.2.2]:23234 "* && " $* " == *" StrictHostKeyChecking=yes "* ]] || exit 255
export SSH_CONNECTION='192.0.2.1 22345 192.0.2.2 23234'
cmd=${!#}
exec bash -c "${cmd/ip -j addr show up scope global/ip -j addr show to 2001:db8:20::2\/128}"
`
	if e = os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); e != nil {
		t.Fatal(e)
	}
	if missing == "" {
		t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	} else {
		// Keep the real helper and firewall for the other family, without a PATH fallback.
		for _, tool := range []string{"bash", "python3", "ip", "iptables", "ip6tables"} {
			if tool == missing {
				continue
			}
			path, err := exec.LookPath(tool)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path, filepath.Join(dir, tool)); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PATH", dir)
	}
	a := New(st)
	a.NewUUID = func() string { return "11111111-2222-4333-8444-555555555555" }
	a.GenKeys = func() (string, string, error) {
		b, e := exec.Command("/usr/local/bin/xray", "x25519").Output()
		priv, pub := ParseX25519(string(b))
		return priv, pub, e
	}
	paths := func() NodePaths {
		r := httptest.NewRecorder()
		a.AddressFamilies(r, httptest.NewRequest("GET", "/?id="+id, nil))
		var p NodePaths
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &p) != nil {
			t.Fatal(r.Body.String())
		}
		return p
	}
	before := paths()
	if before.IPv6.Master != "2001:db8:20::1" || before.IPv6.Node != "2001:db8:20::2" || len(selectedFamilies("both", before)) != 2 {
		t.Fatal(before)
	}
	start := func() int {
		w := httptest.NewRecorder()
		a.SurveyStart(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"`+id+`","family":"both"}`)))
		return w.Code
	}
	if e = st.UpsertNode(store.Node{ID: "other", Host: "192.0.2.3", Port: 443, Tunnel: "ws-tls", Enabled: true, Health: "up"}); e != nil {
		t.Fatal(e)
	}
	if code := start(); code != 200 {
		t.Fatalf("%s: rejected with %d", health, code)
	}
	if start() != 409 || surveyPOST(New(st), "other").Code != 409 {
		t.Error("concurrent comparison not rejected")
	}
	if unlock, err := New(st).LockNodeChange(id); err == nil {
		unlock()
		t.Error("node lock released during comparison")
	}
	for end := time.Now().Add(135 * time.Second); SurveyRunning(id); {
		if time.Now().After(end) {
			t.Fatal("unfinished comparison")
		}
		time.Sleep(50 * time.Millisecond)
	}
	w := httptest.NewRecorder()
	a.SurveyStatus(w, httptest.NewRequest("GET", "/?id="+id, nil))
	var rep SurveyReport
	skipped := map[string]string{"iptables": "ipv4", "ip6tables": "ipv6"}[missing]
	if json.Unmarshal(w.Body.Bytes(), &rep) != nil || rep.Progress != "10/10" || rep.Best == "" || rep.BestFamily == "" || rep.BestFamily == skipped || rep.Error != "" || rep.ErrorCode != "" || !rep.Done || len(rep.Results) != 10 {
		t.Fatal(w.Body.String())
	}
	counts := map[string]int{}
	for _, r := range rep.Results {
		counts[r.Family]++
		if r.Family == skipped {
			if r.OK || !r.Skipped || r.Error != "Недоступны компоненты проверки этого семейства адресов" {
				t.Errorf("%+v", r)
			}
		} else if !r.OK || r.Skipped || r.Error != "" || r.DownloadMbps <= 0 {
			t.Errorf("%+v", r)
		}
	}
	p := paths()
	for _, family := range []string{"ipv4", "ipv6"} {
		want := "verified"
		if family == skipped {
			want = "ready"
		}
		if counts[family] != len(SurveyCandidates) || p.path(family).State != want {
			t.Fatal(counts, p)
		}
	}
	var unchanged int
	if e = st.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=? AND host='192.0.2.2' AND ssh_port=23234 AND tunnel='ws-tls' AND port=8443 AND enabled=1 AND health=? AND tunnel_cfg=?`, id, health, cfg).Scan(&unchanged); e != nil || unchanged != 1 {
		t.Fatal("node changed", e)
	}
	t.Log(rep.Progress, p.IPv4.State, p.IPv6.State, "best", rep.BestFamily, "live record unchanged")
}

// Prove the listening working port is blocked before and after the probe.
func blockWorkingTunnel(t *testing.T) {
	t.Helper()
	const addr = "192.0.2.2:8443"
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	check := func(want bool) {
		t.Helper()
		c, e := net.DialTimeout("tcp", addr, time.Second)
		if c != nil {
			c.Close()
		}
		if (e == nil) != want {
			t.Errorf("working tunnel reachable=%t, want %t (%v)", e == nil, want, e)
		}
	}
	rule := func(op string) {
		if out, e := exec.Command("iptables", op, "INPUT", "-d", "192.0.2.2", "-p", "tcp", "--dport", "8443", "-j", "REJECT", "--reject-with", "tcp-reset").CombinedOutput(); e != nil {
			t.Fatalf("%s: %v", out, e)
		}
	}
	check(true)
	rule("-A")
	t.Cleanup(func() { check(false); rule("-D"); check(true) })
	check(false)
}
