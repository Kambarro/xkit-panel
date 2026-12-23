package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc"
)

// Forward to Xray, counting actual mutations (including failed attempts).
type dispatcherRPC struct {
	proxycmd.HandlerServiceClient
	removes    atomic.Int32
	adds       atomic.Int32
	failAdd    atomic.Bool
	dropAdd    atomic.Bool
	lostAdd    atomic.Bool
	lostRemove atomic.Bool
}

func (h *dispatcherRPC) RemoveInbound(ctx context.Context, req *proxycmd.RemoveInboundRequest, opts ...grpc.CallOption) (*proxycmd.RemoveInboundResponse, error) {
	h.removes.Add(1)
	resp, err := h.HandlerServiceClient.RemoveInbound(ctx, req, opts...)
	if err == nil && h.lostRemove.Swap(false) {
		return nil, errors.New("test: remove reply lost")
	}
	return resp, err
}

func (h *dispatcherRPC) AddInbound(ctx context.Context, req *proxycmd.AddInboundRequest, opts ...grpc.CallOption) (*proxycmd.AddInboundResponse, error) {
	h.adds.Add(1)
	if h.dropAdd.Swap(false) {
		return &proxycmd.AddInboundResponse{}, nil
	}
	if h.failAdd.Swap(false) {
		return nil, errors.New("test: add failed")
	}
	resp, err := h.HandlerServiceClient.AddInbound(ctx, req, opts...)
	if err == nil && h.lostAdd.Swap(false) {
		return nil, errors.New("test: add reply lost")
	}
	return resp, err
}

func dispatcherBackend(t *testing.T, port int, marker string) int {
	t.Helper()
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, marker) })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func dispatcherFixture(t *testing.T) (*Server, *dispatcherRPC, func(string, string)) {
	t.Helper()
	if os.Getenv("XKIT_DISPATCHER_NETNS") != "1" {
		t.Skip("requires private lo and tmpfs /etc/letsencrypt/live")
	}
	dir := "/etc/letsencrypt/live/test.local"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cert, key := testCertPEM(t)
	for file, data := range map[string]string{"fullchain.pem": cert, "privkey.pem": key} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dispatcherBackend(t, 8081, "default")
	xc := startHy2Server(t, os.Getenv("XKIT_XRAY_BIN"))
	rpc := &dispatcherRPC{HandlerServiceClient: xc.Handler}
	xc.Handler = rpc
	s := NewServer(testStoreAPI(t), xc, "test", filepath.Base(dir))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(cert))
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "test.local", NextProtos: []string{"http/1.1"}}}
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	check := func(path, want string) {
		t.Helper()
		resp, err := c.Get("https://127.0.0.1:9443" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != want {
			t.Fatalf("fallback %s: got %q, want %q (err %v)", path, got, want, err)
		}
	}
	return s, rpc, check
}

func TestMaskingDispatcherFirstAdd(t *testing.T) {
	for _, failure := range []string{"insert", "lost reply", "lost reply with snapshot"} {
		t.Run(failure, func(t *testing.T) {
			s, rpc, check := dispatcherFixture(t)
			r := httptest.NewRequest("GET", "/", nil)
			if failure == "lost reply with snapshot" {
				if err := s.ensureDispatcher(r); err != nil {
					t.Fatal(err)
				}
				if err := s.xray.RemoveInbound(t.Context(), dispatcherTag); err != nil {
					t.Fatal(err)
				}
				rpc.adds.Store(0)
				rpc.removes.Store(0)
			}
			old, err := s.store.GetInbound(dispatcherTag)
			if err != nil {
				t.Fatal(err)
			}
			want := "add reply lost"
			if failure == "insert" {
				want = "snapshot rejected"
				if _, err := s.store.DB().Exec(`CREATE TRIGGER reject_snapshot BEFORE INSERT ON inbounds WHEN NEW.tag='tls-dispatcher' BEGIN SELECT RAISE(FAIL,'snapshot rejected'); END`); err != nil {
					t.Fatal(err)
				}
			} else {
				rpc.lostAdd.Store(true)
			}
			if err := s.ensureDispatcher(r); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want %s, got %v", want, err)
			}
			if got, err := s.store.GetInbound(dispatcherTag); err != nil || (got == nil) != (old == nil) || old != nil && *got != *old {
				t.Fatal("original snapshot changed")
			}
			if live, err := s.xray.HasInboundTag(t.Context(), dispatcherTag); err != nil || live || rpc.adds.Load() != 1 || rpc.removes.Load() != 1 {
				t.Errorf("live=%v err=%v adds=%d removes=%d", live, err, rpc.adds.Load(), rpc.removes.Load())
			}
			if _, err := s.store.DB().Exec(`DROP TRIGGER IF EXISTS reject_snapshot`); err != nil {
				t.Fatal(err)
			}
			if err := s.ensureDispatcher(r); err != nil {
				t.Fatal("retry:", err)
			}
			if got, err := s.store.GetInbound(dispatcherTag); err != nil || got == nil || rpc.adds.Load() != 2 {
				t.Fatal("retry did not create and save dispatcher")
			}
			check("/", "default")
		})
	}
}

func TestMaskingDispatcherRestart(t *testing.T) {
	s, rpc, check := dispatcherFixture(t)
	r := httptest.NewRequest("GET", "/", nil)
	if err := s.ensureDispatcher(r); err != nil {
		t.Fatal(err)
	}
	check("/", "default")
	if rpc.removes.Load() != 0 || rpc.adds.Load() != 1 {
		t.Fatal("unexpected initial mutations")
	}
	rpc.adds.Store(0)
	s = NewServer(s.store, s.xray, "test", s.domain)
	s.RestoreInbounds()
	check("/", "default")
	if rpc.removes.Load() != 0 || rpc.adds.Load() != 0 {
		t.Errorf("unchanged dispatcher removed %d, added %d", rpc.removes.Load(), rpc.adds.Load())
	}
	if err := s.xray.RemoveInbound(t.Context(), dispatcherTag); err != nil {
		t.Fatal(err)
	}
	rpc.removes.Store(0)
	rpc.adds.Store(0)
	if err := s.ensureDispatcher(r); err != nil {
		t.Fatal(err)
	}
	check("/", "default")
	if rpc.removes.Load() != 0 || rpc.adds.Load() != 1 {
		t.Errorf("missing dispatcher removed %d, added %d", rpc.removes.Load(), rpc.adds.Load())
	}
	if err := s.xray.RemoveInbound(t.Context(), dispatcherTag); err != nil {
		t.Fatal(err)
	}
	rpc.removes.Store(0)
	rpc.adds.Store(0)
	s.RestoreInbounds()
	check("/", "default")
	if rpc.removes.Load() != 0 || rpc.adds.Load() != 1 {
		t.Fatal("startup with a stale DB must restore once")
	}
	var warnings int
	if err := s.store.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='masking' AND severity IN ('warn','error')`).Scan(&warnings); err != nil || warnings != 0 {
		t.Fatal("unexpected dispatcher warnings")
	}
}

func TestMaskingDispatcherFallback(t *testing.T) {
	s, rpc, check := dispatcherFixture(t)
	r := httptest.NewRequest("GET", "/", nil)
	if err := s.ensureDispatcher(r); err != nil {
		t.Fatal(err)
	}
	old, err := s.store.GetInbound(dispatcherTag)
	if err != nil || old == nil {
		t.Fatal("missing snapshot")
	}
	ws := store.Inbound{Tag: "test-ws", Protocol: "vless", Listen: "127.0.0.1", Network: "ws", Enabled: true, Hidden: true, InSub: true, PublicPort: 443, Port: dispatcherBackend(t, 0, "ws"), Stream: `{"network":"ws","wsSettings":{"path":"/socket"}}`, Settings: `{"clients":[],"decryption":"none","subTls":true}`}
	if err := s.store.UpsertInbound(ws); err != nil {
		t.Fatal(err)
	}
	keyFile := "/etc/letsencrypt/live/test.local/privkey.pem"
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongKey := testCertPEM(t)
	if err := os.WriteFile(keyFile, []byte(wrongKey), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureDispatcher(r); err == nil || rpc.removes.Load() != 0 {
		t.Fatal("bad local key put existing listener at risk")
	}
	if err := os.WriteFile(keyFile, key, 0600); err != nil {
		t.Fatal(err)
	}
	check("/socket", "default")
	rpc.lostRemove.Store(true)
	if err := s.ensureDispatcher(r); err == nil {
		t.Fatal("lost remove reply treated as success")
	}
	check("/socket", "default")
	rpc.lostAdd.Store(true)
	if err := s.ensureDispatcher(r); err == nil || !strings.Contains(err.Error(), "add reply lost") {
		t.Fatalf("expected lost replacement reply, got %v", err)
	}
	check("/socket", "default")
	rpc.dropAdd.Store(true)
	if err := s.ensureDispatcher(r); err == nil {
		t.Fatal("acknowledged add without listener treated as success")
	}
	check("/socket", "default")
	rpc.failAdd.Store(true)
	if err := s.ensureDispatcher(r); err == nil {
		t.Fatal("failed replacement returned success")
	}
	if saved, err := s.store.GetInbound(dispatcherTag); err != nil || saved == nil || *saved != *old {
		t.Fatal("original snapshot lost")
	}
	check("/socket", "default")
	rpc.removes.Store(0)
	rpc.adds.Store(0)
	results := make(chan error, 4)
	for range cap(results) {
		go func() { results <- s.ensureDispatcher(r) }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if rpc.removes.Load() != 1 || rpc.adds.Load() != 1 {
		t.Fatalf("expected one replacement, got %d removals and %d adds", rpc.removes.Load(), rpc.adds.Load())
	}
	check("/socket", "ws")
	check("/", "default")
	if _, err := s.store.DB().Exec(`CREATE TRIGGER reject_snapshot BEFORE UPDATE ON inbounds WHEN NEW.tag='tls-dispatcher' BEGIN SELECT RAISE(FAIL,'snapshot rejected'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetInboundEnabled(ws.Tag, false); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureDispatcher(r); err == nil {
		t.Fatal("rejected snapshot treated as success")
	}
	check("/socket", "ws")
	ws.Enabled = false
	if got, err := s.store.GetInbound(ws.Tag); err != nil || got == nil || *got != ws {
		t.Fatal("client metadata changed")
	}
}

func TestMaskingDispatcherForeign(t *testing.T) {
	s, rpc, check := dispatcherFixture(t)
	r := httptest.NewRequest("GET", "/", nil)
	if err := s.ensureDispatcher(r); err != nil {
		t.Fatal(err)
	}
	old, err := s.store.GetInbound(dispatcherTag)
	if err != nil || old == nil {
		t.Fatal("missing snapshot")
	}
	if err := s.xray.RemoveInbound(t.Context(), dispatcherTag); err != nil {
		t.Fatal(err)
	}
	other := *old
	other.Stream = strings.Replace(old.Stream, `"network":"tcp"`, `"network":"ws"`, 1)
	if err := s.xray.AddInbound(t.Context(), buildInboundJSON(other)); err != nil {
		t.Fatal(err)
	}
	rpc.removes.Store(0)
	if err := s.ensureDispatcher(r); err == nil || rpc.removes.Load() != 0 {
		t.Error("foreign transport accepted or removed")
	}
	if err := s.xray.RemoveInbound(t.Context(), dispatcherTag); err != nil {
		t.Fatal(err)
	}
	other = *old
	other.Settings = fmt.Sprintf(`{"clients":[],"decryption":"none","fallbacks":[{"dest":%d,"xver":0}]}`, dispatcherBackend(t, 0, "foreign"))
	if err := s.xray.AddInbound(t.Context(), buildInboundJSON(other)); err != nil {
		t.Fatal(err)
	}
	rpc.removes.Store(0)
	rpc.adds.Store(0)
	if err := s.ensureDispatcher(r); err == nil {
		t.Error("unexpected live fallback accepted")
	}
	if err := s.store.UpsertInbound(other); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureDispatcher(r); err == nil {
		t.Error("unknown snapshot adopted")
	}
	if err := s.store.DeleteInbound(dispatcherTag); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureDispatcher(r); err == nil {
		t.Error("untracked tag adopted")
	}
	check("/", "foreign")
	if rpc.removes.Load() != 0 || rpc.adds.Load() != 0 {
		t.Fatal("foreign dispatcher modified")
	}
}

func TestMaskingDispatcherGhost(t *testing.T) {
	s, rpc, check := dispatcherFixture(t)
	r := httptest.NewRequest("GET", "/", nil)
	if err := s.ensureDispatcher(r); err != nil {
		t.Fatal(err)
	}
	old, err := s.store.GetInbound(dispatcherTag)
	if err != nil || old == nil {
		t.Fatal("missing snapshot")
	}
	if err := s.xray.RemoveInbound(t.Context(), dispatcherTag); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:9443")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rpc.adds.Store(0)
	rpc.removes.Store(0)
	if err := s.ensureDispatcher(r); err == nil || rpc.adds.Load() != 0 || rpc.removes.Load() != 0 {
		t.Fatal("occupied port not protected")
	}
	ln.Close()
	keyFile := "/etc/letsencrypt/live/test.local/privkey.pem"
	if err := os.Rename(keyFile, keyFile+".off"); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureDispatcher(r); err == nil || rpc.adds.Load() != 0 {
		t.Fatal("missing key accepted")
	}
	_, wrongKey := testCertPEM(t)
	if err := os.WriteFile(keyFile, []byte(wrongKey), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureDispatcher(r); err == nil || rpc.adds.Load() != 0 {
		t.Fatal("wrong key added to Xray")
	}
	if err := os.Rename(keyFile+".off", keyFile); err != nil {
		t.Fatal(err)
	}
	// The tag exists, but on a different port: an unrelated inbound is not ours to delete.
	wrong := *old
	wrong.Port = 19443
	if err := s.xray.AddInbound(t.Context(), buildInboundJSON(wrong)); err != nil {
		t.Fatal(err)
	}
	rpc.removes.Store(0)
	if err := s.ensureDispatcher(r); err == nil || rpc.removes.Load() != 0 {
		t.Fatal("wrong listener accepted or removed")
	}
	if err := s.xray.RemoveInbound(t.Context(), dispatcherTag); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureDispatcher(r); err != nil {
		t.Fatal(err)
	}
	check("/", "default")
}

func TestMaskingDispatcherUnknown(t *testing.T) {
	st := testStoreAPI(t)
	anchor := store.Inbound{Tag: realityAnchorTag, Protocol: "vless", Port: 443, Enabled: true, Stream: `{"realitySettings":{"dest":"127.0.0.1:8443"}}`}
	if err := st.UpsertInbound(anchor); err != nil {
		t.Fatal(err)
	}
	for _, xc := range []*xray.Client{nil, {}} {
		s := NewServer(st, xc, "test", "test.local")
		if err := s.ensureDispatcher(httptest.NewRequest("GET", "/", nil)); err == nil {
			t.Fatal("unavailable Xray treated as success")
		}
		if got, err := st.GetInbound(anchor.Tag); err != nil || got == nil || *got != anchor {
			t.Fatal("REALITY changed before a verified dispatcher")
		}
		if got, err := st.GetInbound(dispatcherTag); err != nil || got != nil {
			t.Fatal("unverified dispatcher saved")
		}
	}
}
