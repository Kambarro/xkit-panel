package antifilter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

type backgroundHTTP func(*http.Request) (*http.Response, error)

func (f backgroundHTTP) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBackgroundRouting(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := NewManager(st, t.TempDir(), t.TempDir())
	geo := testGeositeDat(t)
	ips := []byte(genLines(12, "192.0.2"))
	send := true
	tag := "one"
	m.HTTP = &http.Client{Transport: backgroundHTTP(func(r *http.Request) (*http.Response, error) {
		code := 304
		var body []byte
		if send {
			switch r.URL.String() {
			case URLGeositeRaw:
				code, body = 200, geo
			case URLSubnet:
				code, body = 200, ips
			}
		}
		return &http.Response{StatusCode: code, Header: http.Header{"Etag": {tag}}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	ctx := t.Context()
	var applied routingAck
	calls := 0
	fail := false
	tick := func(want int) {
		t.Helper()
		m.backgroundRefresh(ctx, &applied, func(context.Context) error {
			calls++
			if fail {
				return errors.New("apply failed")
			}
			return nil
		})
		if calls != want {
			t.Fatalf("calls=%d want %d", calls, want)
		}
	}
	tick(1)
	first := m.ActiveDatFile()
	tag = "two"
	tick(1)
	if first != m.ActiveDatFile() {
		t.Fatal("identical IP union rotated")
	}
	send = false
	tick(1)
	send = true
	geo = bytes.ReplaceAll(geo, []byte("youtube.com"), []byte("example.org"))
	if _, err := m.RefreshNow(ctx); err != nil {
		t.Fatal(err)
	}
	send = false
	fail = true
	tick(2)
	fail = false
	tick(3)
	tick(3)
	send = true
	ips = []byte(genLines(12, "198.51.100"))
	tick(4)
	if first == m.ActiveDatFile() {
		t.Fatal("changed union did not rotate")
	}
	// Ручной refresh между началом и подтверждением фонового apply.
	var restarted routingAck
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		m.backgroundRefresh(ctx, &restarted, func(context.Context) error { close(entered); <-release; return nil })
	}()
	<-entered
	geo = bytes.ReplaceAll(geo, []byte("example.org"), []byte("another.org"))
	_, err = m.RefreshNow(ctx)
	close(release)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	applied = restarted
	send = false
	tick(5)
	tick(5)
	// Новый GeoSite установлен, но запись IP в неактивный слот не удалась.
	slot := filepath.Join(m.AssetDir, first)
	if err := os.Rename(slot, slot+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(slot, 0700); err != nil {
		t.Fatal(err)
	}
	send = true
	ips = []byte(genLines(12, "203.0.113"))
	geo = bytes.ReplaceAll(geo, []byte("another.org"), []byte("changed.org"))
	tick(6)
	if st.AntifilterState().Error == "" {
		t.Fatal("expected partial write failure")
	}
	if err := os.Rename(slot, slot+".dir"); err != nil {
		t.Fatal(err)
	}
	send = false
	if _, err := m.RefreshNow(ctx); err != nil {
		t.Fatal(err)
	}
	tick(7)
	tick(7)
	if m.ActiveDatFile() != first {
		t.Fatal("cached IP change lost after 304")
	}
}
