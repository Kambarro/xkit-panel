package nodesapi

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
	cmd := a.nodeSSHCommand(t.Context(), host, "true")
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
