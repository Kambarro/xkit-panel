package nodesapi

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestAWGSingleResolution(t *testing.T) {
	dir := t.TempDir()
	st, e := store.Open(filepath.Join(dir, "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	const host = "pool.example.invalid"
	if e = st.UpsertNode(store.Node{ID: "pinned", Host: host, SSHPort: 2222}); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	trace := filepath.Join(dir, "trace")
	t.Setenv("TRACE", trace)
	if e = os.WriteFile(filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
case " $* " in *" -p 2222 "*"HostKeyAlias=[pool.example.invalid]:2222"*"StrictHostKeyChecking=yes"*"root@192.0.2.2 "*) ;; *) echo mismatch >> "$TRACE";exit 92;; esac
case "$*" in
 *'ip -j addr show'*) echo inventory >> "$TRACE";printf '%s\n' '192.0.2.1 50000 10.1.1.1 2222' '[]';;
 *'ufw status verbose'*)
   case "$*" in
     *'ufw allow proto udp from 192.0.2.1 to 10.1.1.1 port 51821 '*) echo firewall >> "$TRACE";;
     *) echo wrong-dnat >> "$TRACE"; exit 93;;
   esac;;
 *) echo agent >> "$TRACE";;
esac
`), 0700); e != nil {
		t.Fatal(e)
	}
	calls := 0
	resolve := func(context.Context, string, string) ([]netip.Addr, error) {
		calls++
		return []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}, nil
	}
	pin, err := New(st).pinAWG("pinned", host, 51821, resolve)
	if err != nil {
		traceData, _ := os.ReadFile(trace)
		t.Fatal(err, string(traceData))
	}
	for _, op := range []string{"stop", "start"} {
		if _, err = pin.Run(op); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(trace)
	if calls != 1 || pin.IP.String() != "192.0.2.2" || strings.TrimSpace(string(b)) != "inventory\nfirewall\nagent\nagent" {
		t.Fatal(calls, pin.IP, string(b))
	}
	// MTU: neither a different family nor another A record is a fallback.
	if err := os.Remove(trace); err != nil {
		t.Fatal(err)
	}
	calls = 0
	pool := func(context.Context, string, string) ([]netip.Addr, error) {
		calls++
		return []netip.Addr{netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("192.0.2.3"), pin.IP}, nil
	}
	if _, err := New(st).pinAWGAt("pinned", host, 51821, netip.MustParseAddr("192.0.2.4"), pool); err == nil {
		t.Fatal("accepted an address outside DNS")
	}
	selected, err := New(st).pinAWGAt("pinned", host, 51821, pin.IP, pool)
	b, _ = os.ReadFile(trace)
	if err != nil || calls != 2 || selected != pin || string(b) != "inventory\nfirewall\n" {
		t.Fatal(err, calls, selected.IP, string(b))
	}
}
