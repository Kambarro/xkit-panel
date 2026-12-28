package securityapi

import (
	"os"
	"strings"
	"testing"
)

func TestFail2banPolicyAppearedDuringInstall(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("D", dir)
	t.Chdir(dir)
	readyNFT(t, dir)
	putRepair(t, dir+"/systemctl", "#!/bin/sh\nexit 3")
	if err := os.WriteFile(dir+"/apt-get", []byte(`#!/bin/sh
/bin/mkdir -p "$D/etc/jail.d"
echo custom > "$D/etc/jail.d/owner.local"
/bin/cp /bin/true "$D/fail2ban-client"`), 0700); err != nil {
		t.Fatal(err)
	}
	if err := setupMasterFail2ban(dir+"/etc", "31111", true); err == nil {
		t.Fatal("expected conflict")
	}
	if _, err := os.Stat(dir + "/etc/jail.d/xkit-sshd.local"); !os.IsNotExist(err) {
		t.Fatal("policy overlay")
	}
	if data, err := os.ReadFile(dir + "/etc/jail.d/owner.local"); err != nil || string(data) != "custom\n" {
		t.Fatal("owner file modified")
	}
}

func TestMasterFail2ban(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		installed, custom, manual bool
		want                      string
	}{
		{"clean", false, false, false, "apt-get install -y -qq fail2ban"},
		{"doctor install", false, false, true, "apt-get install -y -qq fail2ban"},
		{"existing", true, true, false, "client status sshd"},
		{"orphan", false, true, false, ""},
		{"manual", true, true, true, "systemctl enable --now fail2ban"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			conf := dir + "/fail2ban"
			t.Chdir(dir)
			readyNFT(t, dir)
			t.Setenv("PATH", dir)
			t.Setenv("D", dir)
			put := func(path, body string) {
				t.Helper()
				if err := os.WriteFile(dir+"/"+path, []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.custom {
				if err := os.Mkdir(conf, 0755); err != nil {
					t.Fatal(err)
				}
				put("fail2ban/jail.local", "custom")
			}
			put("systemctl", `#!/bin/sh
 echo systemctl "$@" >> "$D/log"
 case "$1" in
 is-active) [ -f "$D/active" ] || exit 3;;
 is-enabled) echo enabled;;
 start|enable) : > "$D/active";;
 *) exit 1;;
 esac`)
			put("apt-get", `#!/bin/sh
 echo apt-get "$@" >> "$D/log"
 /bin/mkdir -p "$D/fail2ban/jail.d"
 /bin/cp "$D/client" "$D/fail2ban-client"`)
			client := `#!/bin/sh
 echo client "$@" >> "$D/log"
 case "$*" in
 'get sshd actions') echo iptables-multiport;;
 'get sshd action iptables-multiport port') echo 31111;;
 'get sshd action iptables-multiport protocol') echo tcp;;
 esac`
			put("client", client)
			if tc.installed {
				put("fail2ban-client", client)
				if !tc.manual {
					put("active", "")
				}
			}
			err := setupMasterFail2ban(conf, "31111", tc.manual)
			if (err != nil) != (tc.custom && !tc.installed) {
				t.Fatalf("unexpected result: %v", err)
			}
			log, _ := os.ReadFile(dir + "/log")
			if !strings.Contains(string(log), tc.want) || tc.want == "" && len(log) > 0 {
				t.Fatalf("unexpected commands %s", log)
			}
			cfg, err := os.ReadFile(conf + "/jail.d/xkit-sshd.local")
			if tc.custom {
				if !tc.manual {
					checkReadOnlySetup(t, string(log))
				}
				orig, _ := os.ReadFile(conf + "/jail.local")
				if string(orig) != "custom" || !os.IsNotExist(err) {
					t.Fatal("policy replaced")
				}
				return
			}
			if err != nil || !strings.Contains(string(cfg), "port = 31111") || !strings.Contains(string(log), "client status sshd") {
				t.Fatalf("%s %v %s", cfg, err, log)
			}
			if err := setupMasterFail2ban(conf, "22222", false); err == nil {
				t.Fatal("existing jail on a different port accepted")
			}
			after, _ := os.ReadFile(dir + "/log")
			checkReadOnlySetup(t, string(after[len(log):]))
			again, _ := os.ReadFile(conf + "/jail.d/xkit-sshd.local")
			if string(again) != string(cfg) {
				t.Fatal("repeat changed state")
			}
		})
	}
}
