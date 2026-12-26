package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
)

func checkCascadeView(t *testing.T, s *Server, tunnel string, mtu int) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.nodes(rec, httptest.NewRequest("GET", "/api/nodes", nil))
	var nodes []struct {
		Tunnel string
		MTU    int
	}
	if json.Unmarshal(rec.Body.Bytes(), &nodes) != nil || len(nodes) != 1 || nodes[0].Tunnel != tunnel || nodes[0].MTU != mtu {
		t.Fatalf("/api/nodes: got %v, want %s MTU %d", nodes, tunnel, mtu)
	}
}

func TestMTUCascadeSavedView(t *testing.T) {
	st := testStoreAPI(t)
	s, _ := setupAWGTransportFixture(t, st)
	st.SetNodeMTU(awgRegressionNode, 1340)
	st.SetDefaultNodeMTU(1290)
	for _, tc := range []struct {
		params string
		want   int
	}{
		{`{"MTU":1200}`, 1340}, // Legacy: use NodeMTU, not the last effective value.
		{`{"MTU":1200,"mtu_override":1220}`, 1220},
		{`{"MTU":1200,"mtu_override":0}`, 1290},
	} {
		if _, err := st.DB().Exec(`UPDATE awg_cascades SET params=?`, tc.params); err != nil {
			t.Fatal(err)
		}
		checkCascadeView(t, s, "awg", tc.want)
	}
}

// Run in a private network namespace: the real AWG client sends keepalives.
func TestMTUCascadeFallback(t *testing.T) {
	if links, err := net.Interfaces(); err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Skip("requires an isolated network with only lo up")
	}
	for _, tc := range []struct {
		tunnel string
		mtu    int
	}{{"ws-tls", 1340}, {"ws-tls", 0}, {"hysteria2", 1320}} {
		t.Run(fmt.Sprintf("%s-%d", tc.tunnel, tc.mtu), func(t *testing.T) {
			const id = awgRegressionNode
			st := testStoreAPI(t)
			s, master := setupAWGTransportFixture(t, st)
			if _, err := st.DB().Exec(`UPDATE nodes SET tunnel=?, mtu=? WHERE id=?`, tc.tunnel, tc.mtu, id); err != nil {
				t.Fatal(err)
			}
			if tc.tunnel == "hysteria2" {
				if _, err := st.DB().Exec(`UPDATE awg_cascades SET params='{"S4":23,"MTU":1170}'`); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := st.DB().Exec(`CREATE TRIGGER keep_tcp BEFORE UPDATE OF mtu ON nodes BEGIN SELECT RAISE(ABORT,'TCP touched'); END;
				CREATE TRIGGER reject_awg BEFORE UPDATE ON awg_cascades WHEN json_extract(NEW.params,'$.MTU')=1234 BEGIN SELECT RAISE(ABORT,'AWG refused'); END;`); err != nil {
				t.Fatal(err)
			}
			fallback := st.NodeMTU(id)
			_, peer, err := amnezia.GenKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("TEST_PEER", peer)
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(`#!/bin/sh
case "$*" in
  *"ip -j addr show"*) printf '%s\n' '192.0.2.1 23000 192.0.2.2 22' '[]' ;;
  *"ufw status verbose"*) exit 0 ;;
  *"9101/tunnel"*) printf '{"ok":true,"pub_key":"%s"}' "$TEST_PEER" ;;
  *) touch "$AWG_TEST_NODE"; exit 1 ;;
esac
`), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			c, err := s.startAWGCascade(id, "192.0.2.2", 51821)
			if err != nil {
				t.Fatal(err)
			}
			defer s.stopAWGUsing(id, func(string) (string, error) { return "", nil })
			if tc.tunnel == "hysteria2" && c.params.S4 != 23 {
				t.Fatal("lost saved S4")
			}
			check := func(want int) {
				t.Helper()
				_, live, err := s.activeNodeMTU(id)
				if err != nil || live == nil || !live.client.Running() || live.params.MTU != want || live.params.S4 != c.params.S4 {
					t.Fatalf("AWG MTU %d / S4 %d not restored: %v", want, c.params.S4, err)
				}
				if ok, _ := s.probeAWGCascade(t.Context(), id); !ok || awgRegressionOutbound(t, master)["protocol"] != "socks" {
					t.Fatal("SOCKS route lost")
				}
				checkCascadeView(t, s, "awg", want)
			}
			apply := func(mtu, want int, reject bool) {
				t.Helper()
				w := httptest.NewRecorder()
				body := fmt.Sprintf(`{"id":%q,"mtu":%d,"transport":"awg"}`, id, mtu)
				s.setNodeMTU(w, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(body)))
				var job struct {
					ID string `json:"job_id"`
				}
				if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil || job.ID == "" {
					t.Fatalf("no job: %d", w.Code)
				}
				if failed, msg := pollApplyDone(t, id); failed != reject {
					t.Fatalf("apply %d failed=%t: %s", mtu, failed, msg)
				}
				if result := migrationJobStatus(id, job.ID); !reject && (result["mtu"] != want || result["transport"] != "awg") {
					t.Fatal("wrong AWG receipt")
				}
				check(want)
			}
			check(fallback)
			apply(1220, 1220, false)
			if tc.tunnel == "hysteria2" {
				// Even if routing and its rollback both fail, the next startup must use the last confirmed MTU.
				bad := t.TempDir()
				if err := os.WriteFile(filepath.Join(bad, "systemctl"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
					t.Fatal(err)
				}
				path := os.Getenv("PATH")
				t.Setenv("PATH", bad+":"+path)
				if _, err := st.DB().Exec(`CREATE TRIGGER forbid_rollback BEFORE UPDATE ON awg_cascades WHEN json_extract(NEW.params,'$.MTU')=1220 BEGIN SELECT RAISE(ABORT,'write failure'); END;`); err != nil {
					t.Fatal(err)
				}
				apply(1200, 1220, true)
				t.Setenv("PATH", path)
				if _, err := st.DB().Exec(`DROP TRIGGER forbid_rollback`); err != nil {
					t.Fatal(err)
				}
				s.stopAWGCascade(id)
				s.RestoreAWGCascades()
				check(1220)
			}
			changeDefault := func(value int) {
				t.Helper()
				w := httptest.NewRecorder()
				s.setMTUDefault(w, httptest.NewRequest("POST", "/api/mtu/default", strings.NewReader(fmt.Sprintf(`{"node":%d}`, value))))
				if w.Code != 200 {
					t.Fatalf("default MTU: %d", w.Code)
				}
			}
			changeDefault(1290)
			check(1220)
			apply(1234, 1220, true)
			s.stopAWGCascade(id)
			s.RestoreAWGCascades()
			check(1220)
			apply(0, st.DefaultNodeMTU(), false)
			changeDefault(1280)
			check(1280)
			s.stopAWGCascade(id)
			s.RestoreAWGCascades()
			check(st.DefaultNodeMTU())
			s.stopAWGCascadeAndRestore(id)
			checkCascadeView(t, s, tc.tunnel, fallback)
			if tc.tunnel == "ws-tls" && s.masterOutboundMTU(id) != fallback {
				t.Fatal("restored TCP MSS no longer matches dormant inbound")
			}
			if _, err := os.Stat(os.Getenv("AWG_TEST_NODE")); !os.IsNotExist(err) {
				t.Fatal("touched dormant node Xray")
			}
		})
	}
}
