package nodesapi

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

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
case "$*" in *'StrictHostKeyChecking=yes'*'IdentitiesOnly=yes'*'IdentityFile=none'*) ;; *) exit 2;; esac
case "$*" in *"UserKnownHostsFile=$HOSTFILE"*) ;; *) exit 2;; esac
case "$*" in *'HostKeyAlias=node'*) ;; *) [ -f "$TRACE.once" ] || exit 3;; esac
case "$*" in
 *'systemd-run'*) echo prepare >> "$TRACE"
 case "$FAIL" in early) exit 1;; unchanged) echo unchanged; exit 0;; esac
 echo dual
 read -r a || exit 1; echo "$a" >> "$TRACE"; if [ "$a" = abort ]; then [ "$FAIL" != cleanup ] || exit 1;echo done;exit 0;fi
 ssh-keygen -F '[node]:34567' -f "$HOSTFILE" >/dev/null || exit 4; echo armed
 read -r a || exit 1; echo "$a" >> "$TRACE"; if [ "$a" = abort ];then echo done;exit 0;fi; [ "$a" = finish ] && [ "$FAIL" != disconnect ] || exit 1
 echo single; read -r a || exit 1; echo "$a" >> "$TRACE"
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
			port, err := moveNodeSSH(&readTimeoutDB{DB: st.DB(), fail: tc.fail}, "n", "root", "node", "key", "192.0.2.1 1234 10.1.1.1 22\n[]", 34567, file, 250*time.Millisecond)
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
			case "disconnect", "unknown", "reverse", "cleanup", "early", "wait":
				want = 0
			}
			if err != nil {
				review := strings.Contains(err.Error(), "вручную проверьте правило UFW allow from 192.0.2.1 to 10.1.1.1 port 34567 proto tcp")
				if review != (tc.fail != "unchanged") {
					t.Fatalf("panel warning: %v", err)
				}
			}
			if saved != tc.port || port != want || (err != nil) != (tc.fail != "" && tc.fail != "retry") || strings.Join(strings.Fields(string(trace)), " ") != tc.trace {
				t.Fatalf("port=%d saved=%d err=%v trace=%s", port, saved, err, trace)
			}
		})
	}
}
