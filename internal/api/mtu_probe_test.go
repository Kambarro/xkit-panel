package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
)

func mtuProbeServer(t *testing.T, tunnel string) *Server {
	t.Helper()
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "mtu-probe", Host: "127.0.0.1", Port: 443, Tunnel: tunnel, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	return NewServer(st, nil, "test", "localhost")
}

func stubDF(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	t.Setenv("DF_LOG", log)
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, "ping"), []byte("#!/bin/sh\necho \"$*\" >> \"$DF_LOG\"\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	return log
}

func probeMTURequest(s *Server, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.probeNodeMTU(w, httptest.NewRequest("POST", "/api/nodes/mtu-probe", strings.NewReader(body)))
	return w
}

func TestMTUProbeRejectsBeforePing(t *testing.T) {
	for _, tt := range []struct {
		tunnel, expected string
		saved            bool
	}{
		{"hy2", "", false}, {"hysteria2", "hysteria2", false}, {"other", "", false},
		{"awg", "", false}, {"tcp", "", true}, {"tcp", "ws-tls", false}, {"tcp", "unknown", false},
	} {
		t.Run(tt.tunnel+"/"+tt.expected, func(t *testing.T) {
			s := mtuProbeServer(t, tt.tunnel)
			if tt.saved {
				if err := s.store.UpsertAWGCascade(store.AWGCascade{NodeID: "mtu-probe", Enabled: true}); err != nil {
					t.Fatal(err)
				}
			}
			calls := stubDF(t, "echo 'bytes from'\n")
			w := probeMTURequest(s, `{"id":"mtu-probe","transport":"`+tt.expected+`"}`)
			if _, err := os.Stat(calls); !os.IsNotExist(err) || w.Code < 400 || strings.Contains(w.Body.String(), "recommended") {
				t.Fatalf("ping log: %v; status %d: %s", err, w.Code, w.Body.String())
			}
		})
	}
}

func limitDF(t *testing.T, ip string, path int) {
	t.Helper()
	t.Setenv("DF_IP", ip)
	t.Setenv("DF_PATH", strconv.Itoa(path))
	stubDF(t, `
case " $* " in *" -M do "*) ;; *) exit 2 ;; esac
while [ "$#" -gt 0 ]; do
    case "$1" in
        -s) shift; payload=$1 ;;
        -4) header=28 ;;
        -6) header=48 ;;
    esac
    dest=$1
    shift
done
[ "$dest" = "$DF_IP" ] && [ -n "$header" ] && [ $((payload+header)) -le "$DF_PATH" ] || exit 1
echo 'bytes from'
`)
}

func checkMTUResult(t *testing.T, w *httptest.ResponseRecorder, transport string, path, rec int) {
	t.Helper()
	var result struct {
		OK                    bool
		ID, Transport         string
		Path                  int `json:"path_mtu"`
		Recommended, Min, Max int
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 200 || !result.OK ||
		result.ID != "mtu-probe" || result.Transport != transport || result.Path != path ||
		result.Recommended != rec || result.Min != store.MTUMin || result.Max != store.MTUMax {
		t.Fatalf("status %d: %s; want %s path=%d recommendation=%d", w.Code, w.Body.String(), transport, path, rec)
	}
}

func TestMTUProbeTCP(t *testing.T) {
	for _, tt := range []struct {
		saved, transport, endpoint string
		path, rec                  int
	}{
		{"reality", "tcp-reality", "", 1500, 1420}, {"xhttp", "xhttp-reality", "::1", 1397, 1397},
		{"ws", "ws-tls", "127.0.0.2", 1000, 1000}, {"grpc", "grpc-tls", "::ffff:127.0.0.1", 1421, 1420},
	} {
		t.Run(tt.transport, func(t *testing.T) {
			s := mtuProbeServer(t, tt.saved)
			s.pathSlot("mtu-probe").endpoint = tt.endpoint
			ip := "127.0.0.1"
			if tt.endpoint != "" {
				ip = netip.MustParseAddr(tt.endpoint).Unmap().String()
			}
			limitDF(t, ip, tt.path)
			w := probeMTURequest(s, `{"id":"mtu-probe","transport":"`+tt.transport+`"}`)
			checkMTUResult(t, w, tt.transport, tt.path, tt.rec)
			if s.pathSlot("mtu-probe").endpoint != tt.endpoint || s.getNode("mtu-probe").MTU != 0 {
				t.Fatal("probe changed route or MTU")
			}
		})
	}
}

func registerMTUProbeAWG(t *testing.T, c *awgCascade) {
	t.Helper()
	cascadesMu.Lock()
	cascades["mtu-probe"] = c
	cascadesMu.Unlock()
	t.Cleanup(func() { cascadesMu.Lock(); delete(cascades, "mtu-probe"); cascadesMu.Unlock() })
}

func TestMTUProbeAWG(t *testing.T) {
	for _, tt := range []struct {
		ip            string
		s4, path, rec int
	}{
		{"127.0.0.2", 100, 1500, 1324}, {"::1", 255, 1500, 1149},
		{"127.0.0.2", 127, 1203, 1000}, {"127.0.0.2", 127, 1202, 0},
	} {
		t.Run(tt.ip+"/"+strconv.Itoa(tt.path), func(t *testing.T) {
			s := mtuProbeServer(t, "hy2")
			s.pathSlot("mtu-probe").endpoint = "127.0.0.3"
			priv, _, err := amnezia.GenKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			_, pub, err := amnezia.GenKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			p, err := amnezia.GenParams()
			if err != nil {
				t.Fatal(err)
			}
			p.S4 = tt.s4
			cfg := amnezia.ClientConfig{PrivKey: priv, PeerPubKey: pub, Params: p, Endpoint: net.JoinHostPort(tt.ip, "51821")}
			client, err := amnezia.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err = client.Start(cfg); err != nil {
				t.Fatal(err)
			}
			defer client.Stop()
			registerMTUProbeAWG(t, &awgCascade{running: true, client: client, params: p})
			limitDF(t, tt.ip, tt.path)
			w := probeMTURequest(s, `{"id":"mtu-probe","transport":"awg"}`)
			// SetEndpointIP requires an explicit pin. Probing must not enable it.
			if err := client.SetEndpointIP(netip.MustParseAddr(tt.ip)); err == nil {
				t.Fatal("probe pinned AWG endpoint")
			}
			if tt.rec == 0 {
				if w.Code != 422 || strings.Contains(w.Body.String(), "recommended") {
					t.Fatalf("unsafe minimum: %d %s", w.Code, w.Body.String())
				}
				return
			}
			checkMTUResult(t, w, "awg", tt.path, tt.rec)
			var probe struct {
				ID string `json:"probe_id"`
			}
			if json.Unmarshal(w.Body.Bytes(), &probe) != nil || probe.ID == "" || strings.Contains(probe.ID, tt.ip) {
				t.Fatal("missing opaque AWG probe reference")
			}
			// Simulate roaming between estimate and Apply without pinning the real client during the probe.
			if _, err := client.PinEndpointIP(); err != nil {
				t.Fatal(err)
			}
			if err := client.SetEndpointIP(netip.MustParseAddr("127.0.0.4")); err != nil {
				t.Fatal(err)
			}
			apply := httptest.NewRecorder()
			body, _ := json.Marshal(map[string]any{"id": "mtu-probe", "transport": "awg", "mtu": tt.rec, "probe_id": probe.ID})
			s.setNodeMTU(apply, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(string(body))))
			if apply.Code == 202 {
				pollApplyDone(t, "mtu-probe")
			}
			if apply.Code != 409 || !client.Running() || s.getNode("mtu-probe").MTU != 0 {
				t.Fatal("roamed estimate allowed to change node")
			}
		})
	}
}

func TestMTUProbeAWGNoClient(t *testing.T) {
	s := mtuProbeServer(t, "tcp")
	c := &awgCascade{running: true}
	registerMTUProbeAWG(t, c)
	if tr, got, err := s.activeNodeMTU("mtu-probe"); err != nil || tr != "awg" || got != c {
		t.Fatalf("activeNodeMTU: %q, %v", tr, err)
	}
	rec := httptest.NewRecorder()
	s.setNodeMTU(rec, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(`{"id":"mtu-probe","transport":"awg","mtu":1220}`)))
	if rec.Code == 202 {
		pollApplyDone(t, "mtu-probe")
	}
	if rec.Code != 409 {
		t.Fatalf("accepted apply without live client: %d", rec.Code)
	}
	log := stubDF(t, "exit 0")
	w := probeMTURequest(s, `{"id":"mtu-probe"}`)
	if _, err := os.Stat(log); !os.IsNotExist(err) || w.Code < 400 || strings.Contains(w.Body.String(), "recommended") {
		t.Fatalf("used TCP for unavailable AWG: %d %s", w.Code, w.Body.String())
	}
}

func TestMTUProbeDiscardsPartialResults(t *testing.T) {
	for _, action := range []string{"transport", "address", "cancel", "ping-error"} {
		t.Run(action, func(t *testing.T) {
			s := mtuProbeServer(t, "ws")
			log := stubDF(t, `
if [ ! -e "$DF_LOG.first" ]; then : > "$DF_LOG.first"; exit 0; fi
: > "$DF_LOG.second"
while [ ! -e "$DF_LOG.resume" ]; do /bin/sleep 0.01; done
exit "${DF_EXIT:-0}"
`)
			if action == "ping-error" {
				t.Setenv("DF_EXIT", "2")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan struct{})
			w := httptest.NewRecorder()
			go func() {
				defer close(done)
				s.probeNodeMTU(w, httptest.NewRequestWithContext(ctx, "POST", "/api/nodes/mtu-probe", strings.NewReader(`{"id":"mtu-probe"}`)))
			}()
			for {
				if _, err := os.Stat(log + ".second"); err == nil {
					break
				}
				select {
				case <-done:
					t.Fatalf("no second ping: %s", w.Body.String())
				case <-time.After(5 * time.Millisecond):
				}
			}
			switch action {
			case "transport":
				if _, err := s.store.DB().Exec(`UPDATE nodes SET tunnel='grpc' WHERE id='mtu-probe'`); err != nil {
					t.Fatal(err)
				}
			case "address":
				slot := s.pathSlot("mtu-probe")
				slot.mu.Lock()
				slot.endpoint = "::1"
				slot.mu.Unlock()
			case "cancel":
				cancel()
			}
			if err := os.WriteFile(log+".resume", nil, 0600); err != nil {
				t.Fatal(err)
			}
			<-done
			if w.Code < 400 || strings.Contains(w.Body.String(), "recommended") {
				t.Fatalf("partial result: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestMTUProbeDeadlineIncludesTransportLookup(t *testing.T) {
	s := mtuProbeServer(t, "ws")
	log := stubDF(t, "exit 0")
	conn, err := s.store.DB().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.probeNodeMTU(w, httptest.NewRequestWithContext(ctx, "POST", "/api/nodes/mtu-probe", strings.NewReader(`{"id":"mtu-probe"}`)))
	}()
	select {
	case <-done:
		if _, err := os.Stat(log); !os.IsNotExist(err) || w.Code != 504 || strings.Contains(w.Body.String(), "recommended") {
			t.Fatalf("deadline: %d %s", w.Code, w.Body.String())
		}
	case <-time.After(time.Second):
		conn.Close()
		<-done
		t.Fatal("transport lookup ignored probe deadline")
	}
}

func TestMTUProbeDomainUsesOneIP(t *testing.T) {
	s := mtuProbeServer(t, "tcp")
	if _, err := s.store.DB().Exec(`UPDATE nodes SET host='localhost' WHERE id='mtu-probe'`); err != nil {
		t.Fatal(err)
	}
	log := stubDF(t, `
case "$*" in
    *-4*" -s "*" 127.0.0.1") header=28 ;;
    *-6*" -s "*" ::1") header=48 ;;
    *) exit 2 ;;
esac
while [ "$1" != -s ]; do shift; done
[ $((header+$2)) -le 1375 ]
`)
	const req = `{"id":"mtu-probe"}`
	w := probeMTURequest(s, req)
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "::1") {
		checkMTUResult(t, w, "tcp-reality", 1375, 1375)
		return
	}
	if strings.Contains(string(calls), "127.0.0.1") {
		t.Fatal("address changed during search")
	}
	t.Run("IPv6", func(t *testing.T) { checkMTUResult(t, w, "tcp-reality", 1375, 1355) })
	limitDF(t, "::1", 1019)
	w = probeMTURequest(s, req)
	if w.Code != 422 || strings.Contains(w.Body.String(), "recommended") {
		t.Fatalf("unsafe domain MTU: %d %s", w.Code, w.Body.String())
	}
}

func TestMTUProbeNoReplies(t *testing.T) {
	s := mtuProbeServer(t, "grpc")
	log := stubDF(t, "exit 1")
	w := probeMTURequest(s, `{"id":"mtu-probe"}`)
	if _, err := os.Stat(log); err != nil || w.Code != 422 || !strings.Contains(w.Body.String(), `"path_mtu":0`) || strings.Contains(w.Body.String(), "recommended") {
		t.Fatalf("no measurement: %v %d %s", err, w.Code, w.Body.String())
	}
}
