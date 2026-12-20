package systemapi

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServerInfoFamilies(t *testing.T) {
	started := make(chan string, 2)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var cache publicIPCachePair
	probe := func(flag string) (string, error) {
		started <- flag
		<-release
		if flag == "-4" {
			return "8.8.8.8\n", nil
		}
		return "2606:4700:4700::1111", nil
	}
	done := make(chan PublicIPs, 1)
	go func() { done <- cache.lookup(probe, nil) }()
	for range 2 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("not parallel")
		}
	}
	close(release)
	ips := <-done
	if ips.V4.IP != "8.8.8.8" || ips.V6.IP != "2606:4700:4700::1111" || ips.Preferred() != "8.8.8.8" {
		t.Fatal(ips)
	}
	cache.v6.until = time.Time{}
	ips = cache.lookup(func(flag string) (string, error) {
		if flag != "-6" {
			t.Error(flag)
		}
		return "", errors.New("failed")
	}, func() ([]net.Addr, error) { return nil, nil })
	if ips.V6.Status != "absent" || ips.V6.IP != "" || ips.V4.IP != "8.8.8.8" {
		t.Fatal(ips)
	}
}

func TestServerInfoProbe(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte("#!/bin/sh\nprintf '%s ' \"$@\""), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, flag := range []string{"-4", "-6"} {
		args, err := probeIP(flag)
		if err != nil || !strings.Contains(args, " "+flag+" ") || !strings.Contains(args, "--max-time 4 ") || !strings.HasSuffix(args, "https://ifconfig.me/ip") {
			t.Fatal(args, err)
		}
	}
}

func TestServerInfoUncertain(t *testing.T) {
	local := func() ([]net.Addr, error) { return []net.Addr{&net.IPNet{IP: net.ParseIP("fd00::1")}}, nil }
	for _, raw := range []string{"", "8.8.8.8", "::ffff:8.8.8.8", "fd00::1", "::1", "<html>"} {
		a := detectAddress("-6", func(string) (string, error) {
			if raw == "" {
				return "", errors.New("timeout")
			}
			return raw, nil
		}, local)
		if a.Status != "error" || a.IP != "" {
			t.Fatal(raw, a)
		}
	}
}
