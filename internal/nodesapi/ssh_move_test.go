package nodesapi

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestLegacySSHMissingNodeKey(t *testing.T) {
	// -G only prints the effective OpenSSH configuration; no connection.
	n := camoTarget{host: "node.example", ssh: 22}
	cmd := n.command(t.Context(), netip.MustParseAddr("192.0.2.2"), "true")
	idx := slices.Index(cmd.Args, nodeSSHKey())
	if idx < 1 || cmd.Args[idx-1] != "-i" || !slices.Contains(cmd.Args, "/dev/null") {
		t.Fatal("expected isolated panel key")
	}
	cmd.Args[idx] = filepath.Join(t.TempDir(), "missing-node_key")
	cmd.Args = slices.Insert(cmd.Args, 1, "-G")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	config := string(out)
	for _, option := range []string{"identityfile none", "identityagent none", "identitiesonly yes", "preferredauthentications publickey"} {
		if !strings.Contains(config, "\n"+option+"\n") {
			t.Errorf("missing %s", option)
		}
	}
	if strings.Count(config, "\nidentityfile ") != 1 {
		t.Fatal("OpenSSH selected other identities without node_key")
	}
}

type readTimeoutDB struct {
	*sql.DB
	fail  string
	reads int
}

func (db *readTimeoutDB) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	db.reads++
	if db.fail == "unknown" || db.fail == "retry" && db.reads == 1 || db.fail == "reverse" && db.reads > 1 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
		cancel()
	}
	return db.DB.QueryRowContext(ctx, q, args...)
}

func TestSSHMoveTransaction(t *testing.T) {
	for _, tc := range []struct {
		fail, trace string
		port        int
	}{
		{"", "prepare probe saving finish probe commit", 34567}, {"probe", "prepare probe abort", 22}, {"db", "prepare probe saving abort", 22}, {"disconnect", "prepare probe saving finish", 34567}, {"final", "prepare probe saving finish probe recover old abort", 22}, {"wrong", "prepare probe abort", 22},
		{"hang", "prepare probe saving finish probe recover old abort", 22},
		{"unknown", "prepare probe saving", 34567},
		{"retry", "prepare probe saving finish probe commit", 34567},
		{"reverse", "prepare probe saving finish probe recover old", 22},
		{"cleanup", "prepare probe abort", 22},
		{"early", "prepare", 22},
		{"wait", "prepare probe saving finish probe commit", 34567},
		{"unchanged", "prepare", 22},
		{"conflict", "prepare probe abort", 22},
		{"changed", "prepare probe abort", 22},
		{"legacy-missing", "prepare", 22},
		{"legacy-before-db", "prepare probe saving", 22},
		{"legacy-unverified", "prepare", 22},
		{"legacy-stale", "prepare probe saving finish recover old abort", 22},
		{"legacy-late", "prepare probe saving finish probe commit recover old abort", 22},
		{"legacy-ok", "prepare probe saving finish probe commit", 34567},
	} {
		t.Run("case-"+tc.fail, func(t *testing.T) {
			dir := t.TempDir()
			pub, e := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, 32)))
			if e != nil {
				t.Fatal(e)
			}
			file := dir + "/custom_hosts"
			original := knownhosts.HashHostname("node") + " " + string(ssh.MarshalAuthorizedKey(pub))
			other, e := ssh.NewPublicKey(ed25519.PublicKey(strings.Repeat("x", 32)))
			if e != nil {
				t.Fatal(e)
			}
			if tc.fail == "conflict" {
				original += knownhosts.HashHostname("[node]:34567") + " " + string(ssh.MarshalAuthorizedKey(other))
			}
			t.Setenv("OTHER", "node "+string(ssh.MarshalAuthorizedKey(other)))
			t.Setenv("HOSTFILE", file)
			if e = os.WriteFile(file, []byte(original), 0600); e != nil {
				t.Fatal(e)
			}
			keygen, e := exec.LookPath("ssh-keygen")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Symlink(keygen, dir+"/ssh-keygen"); e != nil {
				t.Fatal(e)
			}
			st, e := store.Open(filepath.Join(dir, "db"))
			if e != nil {
				t.Fatal(e)
			}
			defer st.Close()
			if e = st.UpsertNode(store.Node{ID: "n", Host: "node", SSHPort: 22}); e != nil {
				t.Fatal(e)
			}
			if tc.fail == "db" {
				if _, e = st.DB().Exec(`CREATE TRIGGER refuse BEFORE UPDATE OF ssh_port ON nodes BEGIN SELECT RAISE(ABORT,'no'); END`); e != nil {
					t.Fatal(e)
				}
			}
			fake := `#!/bin/sh
case "$*" in *'-F /dev/null'*'StrictHostKeyChecking=yes'*'IdentitiesOnly=yes'*'IdentityFile=none'*'IdentityAgent=none'*'PreferredAuthentications=publickey'*'-i key '*) ;; *) exit 2;; esac
case "$*" in *"UserKnownHostsFile=$HOSTFILE"*) ;; *) exit 2;; esac
case "$*" in *'HostKeyAlias=node'*) ;; *) [ -f "$TRACE.once" ] || exit 3;; esac
case "$*" in
 *'systemd-run'*) echo prepare >> "$TRACE"
 case "$FAIL:$*" in
 legacy-*:*'HostName=192.0.2.2'*'class MigrationJail:'*'34567 legacy') ;;
 legacy-*|*'class MigrationJail:'*) exit 7;; esac
 case "$FAIL" in
 early) exit 1;; unchanged) echo unchanged; exit 0;;
 legacy-missing) echo fail2ban; exit 0;;
 legacy-unverified) echo dual;;
 legacy-*) echo 'protected-dual 34567';;
 *) echo dual;; esac
 read -r a || exit 1; echo "$a" >> "$TRACE"; if [ "$a" = abort ]; then [ "$FAIL" != cleanup ] || exit 1;echo done;exit 0;fi
 ssh-keygen -F '[node]:34567' -f "$HOSTFILE" >/dev/null || exit 4
 if [ "$FAIL" = legacy-before-db ];then echo fail2ban;exit 0;fi
 echo armed
 read -r a || exit 1; echo "$a" >> "$TRACE"; if [ "$a" = abort ];then echo done;exit 0;fi; [ "$a" = finish ] && [ "$FAIL" != disconnect ] || exit 1
 case "$FAIL" in legacy-stale) echo 'protected-single 34568';; legacy-*) echo 'protected-single 34567';; *) echo single;; esac
 read -r a || exit 1; echo "$a" >> "$TRACE"
 if [ "$FAIL" = legacy-late ];then echo fail2ban; read -r a || exit 1; echo "$a" >> "$TRACE"; fi
 if [ "$a" = recover ]; then echo restored-dual; read -r a || exit 1; echo "$a" >> "$TRACE"; fi
 echo done; [ "$FAIL" != wait ];;
 *'-p 22 '*) echo old >> "$TRACE";echo '192.0.2.1 4567 10.1.1.1 22';;
 *) echo probe >> "$TRACE"; [ "$FAIL" != probe ] || exit 1
 if [ "$FAIL" = wrong ]; then echo '192.0.2.2 4567 10.1.1.1 34567'; exit 0; fi
 if [ "$FAIL" = cleanup ];then exit 1;fi
 if [ "$FAIL" = changed ];then printf '%s' "$OTHER" > "$HOSTFILE";fi
 if [ -f "$TRACE.once" ];then case "$FAIL" in final|reverse) exit 1;; hang) exec /bin/sleep 2;; esac;fi
 : > "$TRACE.once";echo '192.0.2.1 4567 10.1.1.1 34567';;
esac`
			if e = os.WriteFile(filepath.Join(dir, "ssh"), []byte(fake), 0700); e != nil {
				t.Fatal(e)
			}
			t.Setenv("PATH", dir)
			t.Setenv("TRACE", dir+"/trace")
			t.Setenv("FAIL", tc.fail)
			start := time.Now()
			db := &readTimeoutDB{DB: st.DB(), fail: tc.fail}
			const raw = "192.0.2.1 1234 10.1.1.1 22\n[]"
			var port int
			var err error
			if strings.HasPrefix(tc.fail, "legacy-") {
				port, err = moveNodeSSHPinned(db, "n", "root", "node", "key", raw, 34567, file, 250*time.Millisecond, "192.0.2.2")
				if tc.fail != "legacy-ok" && (err == nil || !strings.Contains(err.Error(), "Fail2ban")) {
					t.Errorf("unprotected migration: %v", err)
				}
			} else {
				port, err = moveNodeSSH(db, "n", "root", "node", "key", raw, 34567, file, 250*time.Millisecond)
			}
			if tc.fail == "hang" && time.Since(start) > time.Second {
				t.Fatal("probe consumed recovery budget")
			}
			var saved int
			if e = st.DB().QueryRow("SELECT ssh_port FROM nodes WHERE id='n'").Scan(&saved); e != nil {
				t.Fatal(e)
			}
			trace, _ := os.ReadFile(dir + "/trace")
			if saved == 34567 {
				match, err := exec.Command("ssh-keygen", "-F", "[node]:34567", "-f", file).Output()
				if err != nil || !strings.Contains(string(match), "\n|1|") || !strings.HasSuffix(string(match), string(ssh.MarshalAuthorizedKey(pub))) {
					t.Fatalf("missing hashed pin: %s %v", match, err)
				}
			}
			want := saved
			switch tc.fail {
			case "disconnect", "unknown", "reverse", "cleanup", "early", "wait", "legacy-unverified":
				want = 0
			}
			if err != nil {
				review := strings.Contains(err.Error(), "вручную проверьте правило UFW allow from 192.0.2.1 to 10.1.1.1 port 34567 proto tcp")
				if review != (tc.fail != "unchanged" && tc.fail != "legacy-missing") {
					t.Fatalf("panel warning: %v", err)
				}
			}
			if saved != tc.port || port != want || (err != nil) != (tc.fail != "" && tc.fail != "retry" && tc.fail != "legacy-ok") || strings.Join(strings.Fields(string(trace)), " ") != tc.trace {
				t.Fatalf("port=%d saved=%d err=%v trace=%s", port, saved, err, trace)
			}
		})
	}
}
