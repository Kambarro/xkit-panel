package nodesapi

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestXrayDNSVote(t *testing.T) {
	for _, tc := range []struct {
		name, reply, want string
		check, cas        bool
		calls             int
		success           bool
	}{
		{"success", "applied\nverified\ncommitted\n", "\"begin\"\n\"check\"\n\"op\"\n", true, true, 1, true},
		{"lost", "", "\"begin\"\n", true, true, 0, false},
		{"no tunnel", "applied\nrolled-back\n", "\"begin\"\n\"abort\"\n", false, true, 0, false},
		{"stale", "applied\nrolled-back\n", "\"begin\"\n\"check\"\n", true, true, 0, false},
		{"cas", "applied\nverified\nrolled-back\n", "\"begin\"\n\"check\"\n\"abort\"\n", true, false, 1, false},
		{"lost reply", "applied\nverified\n", "\"begin\"\n\"check\"\n\"op\"\n", true, true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes bytes.Buffer
			calls := 0
			err := dnsVote(context.Background(), false, &writes, bufio.NewScanner(strings.NewReader(tc.reply)), "op", func() bool { return tc.check }, func() error {
				calls++
				if !tc.cas {
					return errors.New("secret")
				}
				return nil
			})
			if (err == nil) != tc.success || calls != tc.calls || writes.String() != tc.want || err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatal(err, calls, writes.String())
			}
			if tc.name == "lost reply" && !errors.Is(err, ErrDNSUnconfirmed) {
				t.Fatal(err)
			}
		})
	}
}

func TestXrayDNSStamp(t *testing.T) {
	now := time.Now()
	servers := []string{"1.1.1.1", "8.8.8.8"}
	stamp := dnsStamp("A", "file", servers, now.Unix())
	for _, tc := range []struct {
		id, file string
		when     time.Time
		list     []string
		ok       bool
	}{
		{"A", "file", now, servers, true}, {"B", "file", now, servers, false}, {"A", "file", now.Add(6 * time.Minute), servers, false}, {"A", "file", now, servers[1:], false}, {"A", "new", now, servers, false},
	} {
		if validDNSStamp(stamp, tc.id, tc.file, tc.list, tc.when) != tc.ok {
			t.Fatal(tc)
		}
	}
}

func TestXrayDNSWorkerCommand(t *testing.T) {
	target := XrayDNSTarget{node: camoTarget{id: "n", host: "node.example.org", ssh: 2223}, ip: netip.MustParseAddr("192.0.2.3")}
	args := strings.Join(target.command(context.Background(), "TEST").Args, " ")
	for _, flag := range []string{"StrictHostKeyChecking=yes", "HostKeyAlias=[node.example.org]:2223", "HostName=192.0.2.3", "--pipe", "--wait", "Type=exec", "systemd-run"} {
		if !strings.Contains(args, flag) {
			t.Fatal(flag)
		}
	}
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", `p=`+strconv.Quote(dnsProgram())+`; import ast; compile(p,'worker','exec'); assert len(p)<100000`)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
}

func TestXrayDNSAddresses(t *testing.T) {
	for _, x := range []string{"1.1.1.1", "tcp://9.9.9.9", "https://[2606:4700:4700::1111]/dns-query"} {
		if !dnsXrayAddress(x) {
			t.Error(x)
		}
	}
	for _, x := range []string{"10.0.0.1", "127.0.0.1", "ftp://9.9.9.9", "tcp://9.9.9.9:22", "https://9.9.9.9/foreign", "https://key@9.9.9.9/dns-query", "::1", "::ffff:1.1.1.1", "invalid"} {
		if dnsXrayAddress(x) {
			t.Error(x)
		}
	}
}
