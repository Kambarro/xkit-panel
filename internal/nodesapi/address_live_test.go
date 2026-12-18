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
func TestIsolatedAddressAPI(t *testing.T) {
	if os.Getenv("XKIT_SURVEY_NETNS") != "yes" {
		t.Skip("requires private survey namespace")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not a disposable network")
	}
	dir := t.TempDir()
	st, e := store.Open(filepath.Join(dir, "api.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	const id = "dual-api"
	if e = st.UpsertNode(store.Node{ID: id, Host: "127.0.0.2", Port: 443, Tunnel: "ws-tls", Enabled: true, Health: "up"}); e != nil {
		t.Fatal(e)
	}
	// List only the node address, not the master's addresses on this shared test host.
	ssh := `#!/bin/bash
[[ ${@: -2:1} == root@127.0.0.2 ]] || exit 1
export SSH_CONNECTION='127.0.0.1 22345 127.0.0.2 22'
if [[ ${!#} == *'ip -j addr show'* ]]; then
 printf '%s\n' "$SSH_CONNECTION"
 exec ip -j addr show to 2001:db8:20::2/128
fi
exec bash -c "${!#}"
`
	if e = os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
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
		a.SurveyStart(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"dual-api","family":"both"}`)))
		return w.Code
	}
	if start() != 200 || start() != 409 {
		t.Fatal("concurrent comparison not rejected")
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
	if json.Unmarshal(w.Body.Bytes(), &rep) != nil || rep.Progress != "10/10" || rep.BestFamily == "" || !rep.Done || len(rep.Results) != 10 {
		t.Fatal(w.Body.String())
	}
	for _, r := range rep.Results {
		if !r.OK || r.Skipped || r.DownloadMbps <= 0 {
			t.Errorf("%+v", r)
		}
	}
	if p := paths(); p.IPv4.State != "verified" || p.IPv6.State != "verified" {
		t.Fatal(p)
	}
	var unchanged int
	if e = st.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=? AND host='127.0.0.2' AND tunnel='ws-tls' AND port=443`, id).Scan(&unchanged); e != nil || unchanged != 1 {
		t.Fatal("node changed", e)
	}
	t.Log(rep.Progress, "both families verified, live record unchanged")
}
