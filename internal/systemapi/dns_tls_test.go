package systemapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestResolverTLSProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	q := new(dns.Msg).SetQuestion(checkName, dns.TypeA)
	answer := func(m *dns.Msg) *dns.Msg {
		reply := new(dns.Msg).SetReply(m)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: checkName, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.66")}}
		return reply
	}
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(400)
			return
		}
		wire, err := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if err != nil || req.Unpack(wire) != nil {
			w.WriteHeader(400)
			return
		}
		msg := answer(req)
		switch mode.Load() {
		case 1:
			http.Redirect(w, r, "/elsewhere", 302)
			return
		case 2:
			msg.Id++
		case 3:
			w.Write([]byte("not DNS"))
			return
		}
		data, err := msg.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(data)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	listener, err := tls.Listen("tcp", "127.0.0.1:0", server.TLS.Clone())
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	done := make(chan error, 1)
	dot := dns.Server{Listener: listener, Net: "tcp-tls", NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		if err := w.WriteMsg(answer(m)); err != nil {
			t.Error(err)
		}
	})}
	go func() { done <- dot.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		dot.Shutdown()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for _, network := range []string{"dot", "doh"} {
		addr := server.Listener.Addr().String()
		if network == "dot" {
			addr = listener.Addr().String()
		}
		p := resolverProbe{network: network, host: "example.com"}
		m, err := p.secureQuery(ctx, q, addr, pool)
		if err != nil {
			t.Fatal(network, err)
		}
		if status, ips := answerStatus(m, q.Question[0]); status != "ok" || len(ips) != 1 || ips[0] != "192.0.2.66" {
			t.Fatal(status, ips)
		}
		p.host = "unrelated.invalid"
		if _, err := p.secureQuery(ctx, q, addr, pool); err == nil {
			t.Fatal(network, "wrong identity accepted")
		}
	}
	for n := int32(1); n <= 3; n++ {
		mode.Store(n)
		p := resolverProbe{network: "doh", host: "example.com"}
		if _, err := p.secureQuery(ctx, q, server.Listener.Addr().String(), pool); err == nil {
			t.Fatal("wrong HTTP or DNS response accepted", n)
		}
	}
}
