package securityapi

import (
	"os"
	"strings"
	"testing"
)

func TestMasterFail2banBlock(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"no-ss", "ssh_listener"}, {"foreign", "ssh_listener"}, {"mismatch", "ssh_port"},
		{"custom-package", "f2b_policy"}, {"multiple", "f2b_policy"}, {"jail", "f2b_jail"},
		{"absent", "f2b_nft_absent"}, {"ban-current", "f2b_bans"}, {"pending", "f2b_pending"},
		{"inactive-jail", ""}, {"inactive", ""}, {"repairable", ""}, {"protected", ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			d := repairFixture(t)
			t.Setenv("MODE", tc.mode)
			port := "32123"
			switch tc.mode {
			case "mismatch":
				port = ""
			case "protected", "pending":
				putRepair(t, d+"/new", "")
			case "ban-current":
				putRepair(t, d+"/jail.d/zz-xkit-sshd-ports.local", "")
			case "jail":
				putRepair(t, d+"/fail2ban-client", "#!/bin/sh\nexit 1")
			case "inactive-jail", "inactive":
				putRepair(t, d+"/systemctl", "#!/bin/sh\nexit 3")
				if tc.mode == "inactive" {
					putRepair(t, d+"/fail2ban-client", "#!/bin/sh\nexit 1")
				}
			}
			s := inspectMasterAt(t.Context(), port, d, "")
			if s.RepairBlock != tc.want || s.Protected != (tc.mode == "protected") || s.Repairable != (tc.mode == "repairable") {
				t.Errorf("want %q got %+v", tc.want, s.Fail2banState)
			}
		})
	}
}

// Пути /proc подменены только в тестовой копии помощника. Настоящие FD — в namespace.
func socketFixture(t *testing.T) string {
	t.Helper()
	d := repairFixture(t)
	orig := inspectMasterPython
	t.Cleanup(func() { inspectMasterPython = orig })
	inspectMasterPython = strings.NewReplacer("/proc/", d+"/proc/", "/usr/lib/systemd/systemd", d+"/manager", "/lib/systemd/systemd", d+"/manager", "/usr/sbin/sshd", d+"/daemon").Replace(orig)
	for _, name := range []string{"manager", "daemon"} {
		putRepair(t, d+"/"+name, "")
	}
	for path, target := range map[string]string{"1/exe": d + "/manager", "9/exe": d + "/daemon", "9/fd/3": "socket:[41]", "9/fd/4": "socket:[42]", "1/fd/8": "socket:[41]", "1/fd/9": "socket:[42]"} {
		if err := os.MkdirAll(d+"/proc/"+strings.Split(path, "/")[0]+"/fd", 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, d+"/proc/"+path); err != nil {
			t.Fatal(err)
		}
	}
	putRepair(t, d+"/systemctl", `#!/bin/sh
case "$*" in
 'is-active --quiet fail2ban') exit 0;;
 'is-enabled fail2ban') echo enabled;;
 show*ssh.socket*) [ "$SOCKET_MODE" != alias ] || exit 1; /bin/cat "$D/socket";;
 show*sshd.socket*) [ "$SOCKET_MODE" = alias ] || exit 1; /bin/cat "$D/socket";;
 show*ssh.service*|show*sshd.service*) /bin/cat "$D/service";;
 *) exit 99;;
esac`)
	putRepair(t, d+"/ss", `#!/bin/sh
/bin/cat "$D/listeners"`)
	return d
}

const socketInfo = `Listen=0.0.0.0:32123 (Stream)
Listen=[::]:32123 (Stream)
LoadState=loaded
ActiveState=active
Triggers=ssh.service
Id=ssh.socket
`
const sshInfo = `MainPID=9
Id=ssh.service
LoadState=loaded
ActiveState=active
`
const sharedSS = `LISTEN 0 128 0.0.0.0:32123 0.0.0.0:* users:(("sshd",pid=9,fd=3),("systemd",pid=1,fd=8)) ino:41 sk:c
LISTEN 0 128 [::]:32123 [::]:* users:(("systemd",pid=1,fd=9),("sshd",pid=9,fd=4)) ino:42 sk:d v6only:1
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=7,fd=3)) ino:43 sk:e
`

func TestMasterFail2banSocket(t *testing.T) {
	d := socketFixture(t)
	for _, tc := range []struct{ mode, old, new, want string }{
		{"active", "", "", ""}, {"alias", "ssh.", "sshd.", ""}, {"combined", "\nListen=", " ", ""},
		{"dualstack", "[::]:32123 [::]:*", "*:32123 *:*", ""},
		{"empty", socketInfo, "", "ssh_socket"}, {"inactive", "ActiveState=active", "ActiveState=inactive", "ssh_socket"},
		{"missing-v6", `LISTEN 0 128 [::]:32123 [::]:* users:(("systemd",pid=1,fd=9),("sshd",pid=9,fd=4)) ino:42 sk:d v6only:1
`, "", "ssh_socket"},
		{"fake-init", "", "", "ssh_socket"}, {"fake-sshd", "", "", "ssh_socket"},
		{"inactive-service", "Id=ssh.service\nLoadState=loaded\nActiveState=active", "Id=ssh.service\nLoadState=loaded\nActiveState=inactive", "ssh_socket"},
		{"foreign-sshd", "pid=9,fd=4", "pid=8,fd=4", "ssh_socket"},
		{"wrong-service", "Triggers=ssh.service", "Triggers=other.service", "ssh_socket"},
		{"wrong-socket", "Id=ssh.socket", "Id=other.socket", "ssh_socket"},
		{"wrong-pid", "MainPID=9", "MainPID=8", "ssh_socket"}, {"not-init", "pid=1,fd=9", "pid=2,fd=9", "ssh_socket"},
		{"wrong-fd", "pid=9,fd=4", "pid=9,fd=3", "ssh_socket"}, {"wrong-init-fd", "fd=9", "fd=8", "ssh_socket"},
		{"wrong-inode", "ino:42", "ino:41", "ssh_socket"}, {"no-inode", "ino:42", "", "ssh_socket"},
		{"wrong-address", "[::]:32123 (Stream)", "[::1]:32123 (Stream)", "ssh_socket"},
		{"wrong-port", "[::]:32123 (Stream)", "[::]:32124 (Stream)", "ssh_socket"},
		{"wrong-type", "[::]:32123 (Stream)", "[::]:32123 (Datagram)", "ssh_socket"},
		{"foreign", `fd=4))`, `fd=4),("other",pid=8,fd=6))`, "ssh_listener"},
		{"no-sshd", `,("sshd",pid=9,fd=4)`, "", "ssh_socket"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			// Пустой ответ ssh.socket не должен одновременно обнулять статус jail.
			t.Setenv("MODE", "")
			t.Setenv("SOCKET_MODE", tc.mode)
			if pid := map[string]string{"fake-init": "1", "fake-sshd": "9"}[tc.mode]; pid != "" {
				exe := d + "/proc/" + pid + "/exe"
				if err := os.Rename(exe, exe+".orig"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Rename(exe+".orig", exe); err != nil {
						t.Fatal(err)
					}
				})
				putRepair(t, exe, "not the system binary")
			}
			for name, body := range map[string]string{"socket": socketInfo, "service": sshInfo, "listeners": sharedSS} {
				if tc.mode == "dualstack" {
					body = strings.ReplaceAll(body, "v6only:1", "v6only:0")
				}
				if tc.old != "" {
					body = strings.ReplaceAll(body, tc.old, tc.new)
				}
				putRepair(t, d+"/"+name, body)
			}
			s := inspectMasterAt(t.Context(), "32123", d, "")
			if s.RepairBlock != tc.want || s.Repairable != (tc.want == "") || s.report.Listener != s.Repairable || s.Repairable && !s.report.Fallback {
				t.Errorf("want %q got %+v", tc.want, s.Fail2banState)
			}
		})
	}
}

func TestMasterFail2banSocketDrift(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"pre", "post", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			d := socketFixture(t)
			t.Setenv("MODE", mode)
			putRepair(t, d+"/socket", socketInfo)
			putRepair(t, d+"/service", sshInfo)
			putRepair(t, d+"/listeners", sharedSS)
			// Новый, но сам по себе корректный inode IPv6: одного Listener=true недостаточно.
			putRepair(t, d+"/drift", strings.Replace(sharedSS, "ino:42", "ino:99", 1))
			putRepair(t, d+"/ss", `#!/bin/sh
file=listeners
case $MODE in
 pre) [ ! -f "$D/jail.d/zz-xkit-sshd-ports.local" ] || file=drift;;
 post) [ ! -f "$D/new" ] || file=drift;;
 rollback) [ ! -f "$D/new" ] || : >"$D/seen"; [ ! -f "$D/seen" ] || file=drift;;
esac
ino=42
[ "$file" = listeners ] || ino=99
/bin/ln -sf "socket:[$ino]" "$D/proc/1/fd/9"
/bin/ln -sf "socket:[$ino]" "$D/proc/9/fd/4"
/bin/cat "$D/$file"`)
			err := RepairMasterFail2ban(st)
			trace, _ := os.ReadFile(d + "/trace")
			want, reloads := "откат проверен", 2
			if mode == "pre" {
				reloads = 0
			}
			if mode == "rollback" {
				want = "откат не подтверждён"
			}
			if err == nil || !strings.Contains(err.Error(), want) || strings.Count(string(trace), "fail2ban-client reload sshd") != reloads {
				t.Fatalf("%s: %v", mode, err)
			}
		})
	}
}
