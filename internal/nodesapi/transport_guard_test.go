package nodesapi

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestSwitchRecommendation(t *testing.T) {
	st := providerStore(t)
	api := New(st)
	n := store.Node{ID: "comparison", Host: "site.invalid", Enabled: true, SSHPort: 31000, Tunnel: "hysteria2", Port: 443, TunnelCfg: `{"siteManaged":true}`}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	const saved = `{"done":true,"isolated":true,"node_id":"comparison","best":"tcp-reality","best_family":"ipv6","results":[{"transport":"tcp-reality","family":"ipv6","ok":true,"download_mbps":100},{"transport":"hysteria2","family":"ipv4","ok":true,"download_mbps":50}]}`
	if err := st.SetSetting("survey_"+n.ID, saved); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	api.SurveyStatus(w, httptest.NewRequest("GET", "/?id="+n.ID, nil))
	var r SurveyReport
	if json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Best != "hysteria2" || r.BestFamily != "ipv4" || len(r.Results) != 2 || !r.Results[0].OK || st.GetSetting("survey_"+n.ID, "") != saved {
		t.Fatal("inapplicable transport recommended or measurements changed")
	}
}
func TestSwitchNoIssuance(t *testing.T) {
	st := providerStore(t)
	api := New(st)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", filepath.Join(dir, "trace"))
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
case "$*" in *certbot*|*apt-get*) >"$TRACE";;esac
exit 1
`), 0700); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(store.Node{ID: "cert", Host: "site.invalid", Enabled: true, SSHPort: 31000, Tunnel: "tcp-reality", Port: 8444, TunnelCfg: `{"sni":"site.invalid"}`}); err != nil {
		t.Fatal(err)
	}
	if api.ApplyTransport("cert", tunnel.WSTLS) == nil {
		t.Fatal("missing certificate accepted")
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) {
		t.Fatal("certificate issuance requested by transport switch")
	}
}
func TestSwitchRejectsBroadAndDeniedFirewall(t *testing.T) {
	s := switchState{ip: netip.MustParseAddr("192.0.2.2"), src: "192.0.2.1"}
	for _, row := range []string{"8443/tcp DENY IN Anywhere", "8443/tcp ALLOW IN Anywhere", "Anywhere DENY IN 192.0.2.1", "8443/tcp ALLOW 192.0.2.3", "8443/tcp ALLOW IN 192.0.2.3", "8440:8450/tcp REJECT IN Anywhere", "8443/tcp (v6) ALLOW IN Anywhere (v6)"} {
		s.inv.Rules = "Status: active\nDefault: deny (incoming), allow (outgoing)\n" + row + "\n"
		if _, ok := s.access(8443, tunnel.WSTLS); ok {
			t.Errorf("unsafe: %s", row)
		}
	}
}
