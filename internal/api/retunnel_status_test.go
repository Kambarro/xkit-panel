package api

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestIncompleteNodeCannotRetunnel(t *testing.T) {
	st := testStoreAPI(t)
	srv, _ := setupAWGTransportFixture(t, st)
	for _, health := range []string{"down", "provisioning"} {
		if _, err := st.DB().Exec(`UPDATE nodes SET enabled=0, health=?, tunnel_cfg='' WHERE id=?`, health, awgRegressionNode); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"retunnel", "transport", "tunnel/update"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/api/nodes/"+path, strings.NewReader(`{"id":"node-awg-regression","tunnel":"ws-tls","transport":"ws-tls","port":8443}`))
			srv.Router().ServeHTTP(rec, req)
			if rec.Code == 202 {
				pollApplyDone(t, awgRegressionNode)
			}
			if rec.Code != 409 || !strings.Contains(rec.Body.String(), "установ") {
				t.Errorf("%s %s: %d %s", health, path, rec.Code, rec.Body.String())
			}
		}
		if err := srv.applyTransport(awgRegressionNode, tunnel.Hysteria2); err == nil || !strings.Contains(err.Error(), "установ") {
			t.Errorf("direct: %v", err)
		}
	}
}

func TestRetunnelTransaction(t *testing.T) {
	for _, fail := range []string{"tls", "readback", "unchanged", "db", "master", "parallel", ""} {
		t.Run("fail-"+fail, func(t *testing.T) {
			st := testStoreAPI(t)
			srv, master := setupAWGTransportFixture(t, st)
			if _, err := st.DB().Exec(`UPDATE nodes SET tunnel='ws-tls',health='degraded' WHERE id=?`, awgRegressionNode); err != nil {
				t.Fatal(err)
			}
			if _, err := st.DB().Exec(`UPDATE awg_cascades SET enabled=0 WHERE node_id=?`, awgRegressionNode); err != nil {
				t.Fatal(err)
			}
			before := srv.getNode(awgRegressionNode)
			if fail == "db" {
				if _, err := st.DB().Exec(`CREATE TRIGGER reject_transport BEFORE UPDATE OF tunnel ON nodes WHEN NEW.tunnel='hysteria2' BEGIN SELECT RAISE(FAIL,'blocked'); END`); err != nil {
					t.Fatal(err)
				}
			}
			if fail == "master" || fail == "parallel" {
				stubSystemctl(t, 1)
			}
			dir := t.TempDir()
			original := legacyMTUConfig(t, srv.paramsFromCfg(before.Tunnel, before.Host, before.Port, before.TunnelCfg))
			path := filepath.Join(dir, "node.json")
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("NODE_CONFIG", path)
			t.Setenv("TEST_MASTER_CONFIG", master)
			t.Setenv("REJECT_AT", fail)
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			// Simulate the legacy SSH delivery with a real, mutable config and no agent.
			if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
set -eu
for remote do :; done
case "$remote" in
 *'ip -j addr show'*) printf '%s\n' '192.0.2.1 23000 192.0.2.2 22' '[]';;
 *'ufw status verbose'*) exit 0;;
 *TLS_CERT_OK*) [ "$REJECT_AT" != tls ] && echo TLS_CERT_OK;;
 *'systemctl stop xray'*) touch "$NODE_CONFIG.stop";exit 1;;
 *'cat /usr/local/etc/xray/config.json'*)
   if [ "$REJECT_AT" = readback ] && [ -f "$NODE_CONFIG.new" ];then exit 1;fi
   cat "$NODE_CONFIG";;
 *'base64 -d > /usr/local/etc/xray/config.json'*)
   if [ "$REJECT_AT" = unchanged ];then touch "$NODE_CONFIG.new";echo active;exit 0;fi
   if [ "$REJECT_AT" = parallel ] && [ ! -f "$NODE_CONFIG.new" ];then
     python3 -c 'import json,sys;p=sys.argv[1];d=json.load(open(p));d["otherChange"]=True;json.dump(d,open(p,"w"))' "$TEST_MASTER_CONFIG"
   fi
   printf '%s' "$remote" | cut -d "'" -f2 | head -1 | base64 -d > "$NODE_CONFIG"
   touch "$NODE_CONFIG.new";echo active;;
 *) exit 1;;
esac
`), 0700); err != nil {
				t.Fatal(err)
			}
			old, err := os.ReadFile(master)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			srv.nodeRetunnel(rec, httptest.NewRequest("POST", "/api/nodes/retunnel", strings.NewReader(`{"id":"node-awg-regression","tunnel":"hysteria2"}`)))
			if rec.Code != 200 {
				t.Fatal(rec.Code, rec.Body.String())
			}
			failed, msg := pollApplyDone(t, awgRegressionNode)
			if failed != (fail != "") {
				t.Fatal("wrong result", failed, msg)
			}
			if fileExists(path+".stop") || fileExists(path+".new") != (fail != "tls") {
				t.Fatal("wrong phase", msg)
			}
			got := srv.getNode(awgRegressionNode)
			node, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(master)
			if err != nil {
				t.Fatal(err)
			}
			masterOK := string(after) == string(old)
			if fail == "parallel" {
				masterOK = strings.Contains(string(after), `"otherChange"`) && awgRegressionOutbound(t, master)["protocol"] == "socks"
			}
			if failed && (got.Tunnel != before.Tunnel || got.TunnelCfg != before.TunnelCfg || got.Health != before.Health || string(node) != original || !masterOK) {
				t.Fatal("incomplete rollback", msg)
			}
			if !failed && (got.Tunnel != "hysteria2" || string(node) == original || string(after) == string(old)) {
				t.Fatal("not applied")
			}
		})
	}
}

func TestRetunnelRejectsUnconfirmedProvision(t *testing.T) {
	st := testStoreAPI(t)
	srv, _ := setupAWGTransportFixture(t, st)
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nexit 1\n"), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if srv.provisionNode(awgRegressionNode, "Test", "DE", "node.example.com", 22, 443, "hysteria2", "root", "", "test-key", 1) {
		t.Fatal("failed installation returned success")
	}
	var count int
	if e := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='node_retunnel' AND severity='ok'`).Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
}
