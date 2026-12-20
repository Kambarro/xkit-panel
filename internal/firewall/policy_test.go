package firewall

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const defaults = "Default: deny (incoming), allow (outgoing), disabled (routed)\n"

func staticUFW(t *testing.T, status string) func() string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("FW_STATUS", status)
	t.Setenv("FW_LOG", dir+"/calls")
	if err := os.WriteFile(filepath.Join(dir, "ufw"), []byte(`#!/bin/sh
if [ "$1" = status ]; then printf '%s\n' "$FW_STATUS"; exit 0; fi
echo "$*" >> "$FW_LOG"
`), 0700); err != nil {
		t.Fatal(err)
	}
	return func() string { b, _ := os.ReadFile(dir + "/calls"); return string(b) }
}

func TestNoACLExpansion(t *testing.T) {
	for _, rule := range []string{
		"443/tcp ALLOW IN 192.0.2.1", "192.0.2.2 443/tcp ALLOW IN Anywhere", "443/tcp on eth0 ALLOW IN Anywhere",
		"443/tcp DENY IN Anywhere\n443/tcp ALLOW IN Anywhere", "Anywhere REJECT IN 192.0.2.0/24", "400:500/tcp DENY IN Anywhere", "443/tcp LIMIT IN Anywhere", "443/tcp (v6) ALLOW IN Anywhere (v6)",
		"443/tcp ALLOW IN Anywhere\n443/tcp (v6) DENY IN Anywhere (v6)", "443/tcp ALLOW IN 2001:db8::1", "443/tcp ALLOW IN Anywhere\nAnywhere DENY IN 2001:db8::1",
	} {
		t.Run(rule, func(t *testing.T) {
			log := staticUFW(t, "Status: active\n"+defaults+rule)
			if err := Sync(map[int]string{443: "tcp"}, 2222); err == nil || log() != "" {
				t.Fatalf("err=%v calls=%s", err, log())
			}
		})
	}
}

func TestStrictReadback(t *testing.T) {
	for _, rule := range []string{"8443/tcp ALLOW IN Anywhere", "443/udp ALLOW IN Anywhere", "Anywhere ALLOW OUT 443/tcp", "22/tcp ALLOW IN Anywhere # 443/tcp"} {
		log := staticUFW(t, "Status: active\n"+defaults+rule)
		if err := Sync(map[int]string{443: "tcp"}, 2222); err == nil || !strings.Contains(log(), "allow 443/tcp") {
			t.Errorf("%s: err=%v calls=%s", rule, err, log())
		}
	}
	for _, policy := range []string{"", "Default: allow (incoming), allow (outgoing)", "Default: deny (incoming), unknown (outgoing)"} {
		log := staticUFW(t, "Status: active\n"+policy)
		if err := Sync(map[int]string{443: "tcp"}, 2222); err == nil || log() != "" {
			t.Errorf("%s: err=%v calls=%s", policy, err, log())
		}
	}
}

func TestExistingAdminRuleNotRetagged(t *testing.T) {
	log := staticUFW(t, "Status: active\n"+defaults+"443/tcp ALLOW IN Anywhere # admin\n443/tcp DENY IN Anywhere\n443/tcp (v6) ALLOW IN Anywhere (v6)")
	if err := Sync(map[int]string{443: "tcp"}, 2222); err != nil || log() != "" {
		t.Fatalf("err=%v calls=%s", err, log())
	}
}

func TestNumberedDriftStopsCleanup(t *testing.T) {
	for _, bad := range []string{"before", "after", "unchanged", "legacy"} {
		t.Run(bad, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir+":/bin")
			t.Setenv("FW_DIR", dir)
			t.Setenv("DRIFT", bad)
			if err := os.WriteFile(dir+"/ufw", []byte(`#!/bin/sh
if [ "$1" != status ]; then echo "$*" >> "$FW_DIR/log";exit 0;fi
echo 'Status: active'
[ "$2" != verbose ] || echo 'Default: deny (incoming), allow (outgoing)'
comment=XKIT:auto
[ "$DRIFT" != legacy ] || comment=XKIT:xhttp
if [ "$2" = numbered ];then a='[ 1] ';b='[ 2] ';fi
if [ -n "$a" ] && { [ "$DRIFT" = before ] || [ "$DRIFT" = legacy ]; } || { [ -f "$FW_DIR/log" ] && [ "$DRIFT" = after ]; };then comment=admin;fi
echo "${a}9010/tcp ALLOW IN Anywhere # $comment"
echo "${b}9011/tcp ALLOW IN Anywhere # $comment"
`), 0700); err != nil {
				t.Fatal(err)
			}
			if bad == "legacy" {
				if err := CleanupLegacy(nil, 2222); err == nil {
					t.Error("legacy false success")
				}
			} else if err := Sync(nil, 2222); err == nil {
				t.Error("false success")
			}
			b, _ := os.ReadFile(dir + "/log")
			want := ""
			if bad == "after" || bad == "unchanged" {
				want = "--force delete 2\n"
			}
			if string(b) != want {
				t.Errorf("calls: %s", b)
			}
		})
	}
}

func TestSyncRechecksFamilyAfterAllow(t *testing.T) {
	// The first UFW addition reveals IPv6; the existing IPv4-only rule isn't enough.
	calls := fakeUFW(t, `[ 1] 9910/tcp ALLOW IN Anywhere # admin`)
	if err := Sync(map[int]string{9910: "tcp", 9911: "udp"}, 23567); err == nil || !strings.Contains(err.Error(), "IPv6") || strings.Contains(calls(), "9910") {
		t.Fatalf("err=%v calls=%s", err, calls())
	}
}

func TestMalformedIPv6NeverConfirmsAccess(t *testing.T) {
	calls := staticUFW(t, "Status: active\n"+defaults+"443/tcp ALLOW IN Anywhere\n443/tcp (v6) ALLOW IN Anywhere\n")
	if err := Sync(map[int]string{443: "tcp"}, 2222); err == nil || calls() != "" {
		t.Fatalf("err=%v calls=%s", err, calls())
	}
}

func TestDualStackHostWithNoIPv6Rules(t *testing.T) {
	prev := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = prev })
	interfaceAddrs = func() ([]net.Addr, error) { return []net.Addr{&net.IPNet{IP: net.ParseIP("2001:db8::1")}}, nil }
	calls := staticUFW(t, "Status: active\n"+defaults+"443/tcp ALLOW IN Anywhere # admin")
	if err := Sync(map[int]string{443: "tcp"}, 2222); err == nil || !strings.Contains(err.Error(), "IPv6") || calls() != "" {
		t.Fatalf("err=%v calls=%s", err, calls())
	}
}
