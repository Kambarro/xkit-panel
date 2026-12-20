package nodesapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/crypto/ssh"
)

// The real OpenSSH client authenticates against a loopback-only Go SSH fixture.
// This fixture accepts only test commands; it never invokes a shell.
func TestIsolatedPinnedSSH(t *testing.T) {
	if os.Getenv("XKIT_SURVEY_NETNS") != "yes" {
		t.Skip("requires test-isolated-survey.sh")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not a disposable network")
	}
	const host = "pool.example.invalid"
	ln, e := net.Listen("tcp6", "[2001:db8:20::2]:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	// The disposable lab defaults to DROP on ::2. Admit only this test listener.
	rule := []string{"INPUT", "-s", "2001:db8:20::1", "-d", "2001:db8:20::2", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "ACCEPT"}
	if e = exec.Command("ip6tables", append([]string{"-I"}, rule...)...).Run(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if err := exec.Command("ip6tables", append([]string{"-D"}, rule...)...).Run(); err != nil {
			t.Error(err)
		}
	})
	st, e := store.Open(filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	if e = st.UpsertNode(store.Node{ID: "pinned", Host: host, SSHPort: port}); e != nil {
		t.Fatal(e)
	}
	key := func() (ssh.Signer, ed25519.PrivateKey) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return s, k
	}
	server, _ := key()
	client, priv := key()
	wrong, _ := key()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "root" || ssh.FingerprintSHA256(k) != ssh.FingerprintSHA256(client.PublicKey()) {
			return nil, fmt.Errorf("untrusted test key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(server)
	write := func(name string, b []byte) {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err = f.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	block, e := ssh.MarshalPrivateKey(priv, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	write(nodeSSHKey(), pem.EncodeToMemory(block))
	known := filepath.Join(filepath.Dir(nodeSSHKey()), "known_hosts")
	line := func(k ssh.Signer) []byte {
		return []byte(fmt.Sprintf("[%s]:%d %s", host, port, ssh.MarshalAuthorizedKey(k.PublicKey())))
	}
	write(known, line(server))
	var commands atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(8 * time.Second))
				sc, channels, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range channels {
					if ch.ChannelType() != "session" {
						ch.Reject(ssh.UnknownChannelType, "session only")
						continue
					}
					session, in, err := ch.Accept()
					if err != nil {
						return
					}
					for req := range in {
						if req.Type != "exec" {
							req.Reply(false, nil)
							continue
						}
						var msg struct{ Command string }
						if ssh.Unmarshal(req.Payload, &msg) != nil {
							return
						}
						req.Reply(true, nil)
						commands.Add(1)
						var code uint32
						switch {
						case msg.Command == nodeInventory:
							fmt.Fprintln(session, "2001:db8:20::1 50000 2001:db8:20::2", port)
							fmt.Fprintln(session, `[{"addr_info":[{"scope":"global","local":"2001:db8:20::3"},{"scope":"global","local":"2001:db8:20::2"}]}]`)
						case strings.Contains(msg.Command, "ufw status verbose") && strings.Contains(msg.Command, "2001:db8:20::2"):
						case msg.Command == "stop" || msg.Command == "start":
							fmt.Fprintln(session, msg.Command)
						default:
							code = 1
						}
						session.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
						session.Close()
						break
					}
				}
			}()
		}
	}()
	calls := 0
	resolve := func(context.Context, string, string) ([]netip.Addr, error) {
		calls++
		a, b := netip.MustParseAddr("2001:db8:20::2"), netip.MustParseAddr("2001:db8:20::3")
		if calls > 1 {
			a, b = b, a
		}
		return []netip.Addr{a, b}, nil
	}
	pin, err := New(st).pinAWG("pinned", host, 51821, resolve)
	if err != nil {
		t.Fatal(err, commands.Load())
	}
	for _, op := range []string{"stop", "start"} {
		out, e := pin.Run(op)
		if e != nil || strings.TrimSpace(out) != op {
			t.Fatal(op, e)
		}
	}
	if err = os.WriteFile(known, line(wrong), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = pin.Run("start"); err == nil || commands.Load() != 4 || calls != 1 {
		t.Fatal("key mismatch or repeated DNS", commands.Load(), calls)
	}
	t.Log("IPv6: one lookup, inventory + firewall + stop + start authenticated, wrong key rejected; SSH port", port)
}
