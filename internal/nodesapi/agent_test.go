package nodesapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func checkPanelSSH(t *testing.T, args, port, alias string) {
	t.Helper()
	for _, opt := range []string{port, "-i " + nodeSSHKey(), "-F /dev/null", "HostKeyAlias=" + alias,
		"StrictHostKeyChecking=yes", "UserKnownHostsFile=" + panelHosts, "GlobalKnownHostsFile=none", "UpdateHostKeys=no",
		"ControlPath=none", "IdentityFile=none", "IdentitiesOnly=yes", "IdentityAgent=none", "PreferredAuthentications=publickey", "BatchMode=yes"} {
		if !strings.Contains(" "+args+" ", " "+opt+" ") {
			t.Errorf("missing %s", opt)
		}
	}
	if strings.Contains(args, "accept-new") || strings.Count(args, " -i ") != 1 {
		t.Error("unexpected SSH fallback")
	}
}

func TestInstallAgentUsesNodeID(t *testing.T) {
	st := provisionFixture(t, `
for arg do
  case "$arg" in *'systemctl is-active xkit-agent'*) break;; esac
  printf '%s ' "$arg" >> "$TRACE"
done
echo >> "$TRACE"
echo active`)
	old := localAgentBin
	t.Cleanup(func() { localAgentBin = old })
	localAgentBin = filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(localAgentBin, nil, 0600); err != nil {
		t.Fatal(err)
	}
	const host = "2001:db8::1"
	for _, n := range []store.Node{
		{ID: "known", Host: host, SSHPort: 22, Enabled: true},
		{ID: "new", Host: host, SSHPort: 31234, Health: "provisioning"},
		{ID: "invalid", Host: host, SSHPort: -1},
	} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	a := NewDeps(Deps{Store: st, Exec: func(query string, args ...any) error {
		_, err := st.DB().Exec(query, args...)
		return err
	}})
	if a.InstallAgent("known", "other.example.org") == nil || a.InstallAgent("invalid", host) == nil || a.InstallAgent("missing", host) == nil || a.AgentToken("known") != "" || a.AgentToken("invalid") != "" {
		t.Error("invalid target accepted or token modified")
	}
	if _, err := a.SSH(host, "true"); err == nil {
		t.Fatal("ambiguous host accepted without ID")
	}
	for _, tc := range []struct{ id, port, alias string }{{"known", "22", host}, {"new", "31234", "[2001:db8::1]:31234"}} {
		if err := a.InstallAgent(tc.id, host); err != nil {
			t.Fatal(err)
		}
		trace, err := os.ReadFile(os.Getenv("TRACE"))
		lines := strings.Split(strings.TrimSpace(string(trace)), "\n")
		if err != nil || len(lines) != 2 || !strings.Contains(lines[0], "root@[2001:db8::1]:/tmp/xkit-agent-new") || !strings.Contains(lines[1], "root@"+host) {
			t.Fatalf("expected one SCP and one SSH to %s: %v", tc.id, err)
		}
		checkPanelSSH(t, lines[0], "-P "+tc.port, tc.alias)
		checkPanelSSH(t, lines[1], "-p "+tc.port, tc.alias)
		if err := os.Remove(os.Getenv("TRACE")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNodeSSHCommandStrict(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const host = "node.example.org"
	if err := st.UpsertNode(store.Node{ID: "n", Host: host, SSHPort: 24222}); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	cmd, _ := a.nodeSSHCommand(t.Context(), host, "true")
	checkPanelSSH(t, strings.Join(cmd.Args, " "), "-p 24222", "[node.example.org]:24222")
	// -G prints the effective OpenSSH config without connecting or reading the panel key.
	idx := slices.Index(cmd.Args, nodeSSHKey())
	if idx < 1 || !slices.Contains(cmd.Args, "/dev/null") {
		t.Fatal("expected isolated config")
	}
	cmd.Args[idx] = filepath.Join(t.TempDir(), "missing-node_key")
	cmd.Args = slices.Insert(cmd.Args, 1, "-G")
	out, err := cmd.Output()
	if err != nil || strings.Count(string(out), "\nidentityfile ") != 1 || !strings.Contains(string(out), "\nidentityfile none\n") {
		t.Fatalf("OpenSSH selected default identity: %v", err)
	}
}

func TestNodeSSHCommandNoPortFallback(t *testing.T) {
	st := provisionFixture(t, `echo unexpected >> "$TRACE"`)
	for _, n := range []store.Node{
		{ID: "bad", Host: "bad.example.org", SSHPort: 65536},
		{ID: "first", Host: "dup.example.org", SSHPort: 2222},
		{ID: "second", Host: "DUP.example.org", SSHPort: 2223},
	} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	for _, host := range []string{"unknown.example.org", "bad.example.org", "dup.example.org"} {
		if _, err := New(st).SSH(host, "true"); err == nil {
			t.Errorf("unexpected SSH for %s", host)
		}
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) {
		t.Fatal("retried on port 22")
	}
}

func TestSSHEnabledTargetChangedBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		handle func(*API, http.ResponseWriter, *http.Request)
		sql    string
	}{
		{"toggle", (*API).Toggle, ""},
		{"bulk-disable", (*API).BulkEnable, ""},
		{"delete", (*API).DeleteNode, ""},
		{"bulk-delete", (*API).BulkDelete, ""},
		{"expired", (*API).DeleteExpired, ""},
		{"host", nil, `UPDATE nodes SET host='other.example.org'`},
		{"port", nil, `UPDATE nodes SET ssh_port=22`},
		{"duplicate", nil, `INSERT INTO nodes(id,name,country,host,enabled) VALUES('other','other','NL','NODE.example.org',0)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := provisionFixture(t, `echo unexpected >> "$TRACE"`)
			n := store.Node{ID: "n", Host: "node.example.org", SSHPort: 24222, Enabled: true, Expiry: 1}
			if err := st.UpsertNode(n); err != nil {
				t.Fatal(err)
			}
			a := New(st)
			unlock, err := a.LockNodeChange(n.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			// Complete a competing request during command preparation, before exec.Start.
			key := nodeSSHKey
			defer func() { nodeSSHKey = key }()
			nodeSSHKey = func() string {
				if tc.handle != nil {
					other := NewDeps(Deps{Store: st, GetNode: func(string) *store.Node { return &n }})
					w := httptest.NewRecorder()
					tc.handle(other, w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"n","ids":["n"],"enabled":false}`)))
					if w.Code != http.StatusOK {
						t.Fatalf("change: %d %s", w.Code, w.Body)
					}
				} else if _, err := st.DB().Exec(tc.sql); err != nil {
					t.Fatal(err)
				}
				return key()
			}
			_, err = a.SSHEnabledTarget(t.Context(), n.ID, n.Host, n.SSHPort, "update")
			if _, statErr := os.Stat(os.Getenv("TRACE")); err == nil || !os.IsNotExist(statErr) {
				t.Fatalf("SSH started after %s: %v", tc.name, err)
			}
		})
	}
}

func TestSSHEnabledTargetSerializesStart(t *testing.T) {
	st := provisionFixture(t, "exit 1")
	n := store.Node{ID: "n", Host: "node.example.org", SSHPort: 24222, Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := New(st).startEnabledTarget(ctx, n.ID, n.Host, n.SSHPort, func() error {
		before := st.DB().Stats().WaitCount
		go func() {
			defer close(done)
			New(st).BulkEnable(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"ids":["n"],"enabled":false}`)))
		}()
		// Wait for the writer to queue rather than assuming it ran after a sleep.
		for st.DB().Stats().WaitCount == before {
			select {
			case <-done:
				t.Error("disable overtook Start")
				return nil
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Millisecond):
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"changed":1`) {
			t.Fatalf("bulk disable: %d %s", w.Code, w.Body)
		}
	case <-ctx.Done():
		t.Fatal("disable still blocked after Start")
	}
}

func TestSSHEnabledTargetAllowsDisableDuringWait(t *testing.T) {
	st := provisionFixture(t, `echo "$*" > "$TRACE"
while [ ! -f "$TRACE.done" ]; do /bin/sleep 0.01; done
echo stdout; echo stderr >&2; exit 7`)
	fixturePanelKey(t)
	n := store.Node{ID: "n", Host: "node.example.org", SSHPort: 24222, Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	unlock, err := a.LockNodeChange(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	trace := os.Getenv("TRACE")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if _, err := os.Stat(trace); err == nil {
				w := httptest.NewRecorder()
				other := NewDeps(Deps{Store: st, GetNode: func(string) *store.Node { return &n }})
				other.Toggle(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"n","enabled":false}`)))
				if w.Code != http.StatusOK || os.WriteFile(trace+".done", nil, 0600) != nil {
					t.Error("disable failed")
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	out, err := a.SSHEnabledTarget(ctx, n.ID, n.Host, n.SSHPort, "update")
	<-done
	if ctx.Err() != nil || err == nil || out != "stdout\nstderr\n" {
		t.Fatalf("expected stub failure after disable: %q, %v, %v", out, err, ctx.Err())
	}
	args, err := os.ReadFile(trace)
	if err != nil || !strings.HasSuffix(string(args), "root@node.example.org update\n") {
		t.Fatalf("wrong SSH target: %s, %v", args, err)
	}
	checkPanelSSH(t, strings.TrimSpace(string(args)), "-p 24222", "[node.example.org]:24222")
}
func TestDoctorAgentUsesStdin(t *testing.T) {
	st := provisionFixture(t, `case "$*" in *fixture-value*) exit 12;; esac
 case "$*" in *'sh -s'*) body=$(/bin/cat);case "$body" in *fixture-value*) echo active;; *) exit 13;;esac;;esac`)
	old := localAgentBin
	t.Cleanup(func() { localAgentBin = old })
	localAgentBin = filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(localAgentBin, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(store.Node{ID: "edge", Host: "127.0.0.1", Enabled: true, SSHPort: 31234}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE nodes SET agent_token='fixture-value' WHERE id='edge'`); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, Exec: func(q string, args ...any) error { _, e := st.DB().Exec(q, args...); return e }})
	if err := a.InstallAgent("edge", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
}
