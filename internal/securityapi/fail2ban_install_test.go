package securityapi

import (
	"os"
	"strings"
	"testing"
)

// Closed PATH: no real package manager, systemd, mount or firewall commands.
func installTools(t *testing.T, d string) {
	t.Helper()
	putRepair(t, d+"/dpkg", `#!/bin/sh
[ "$*" = --audit ] || exit 99
if [ -f dirty ]; then echo unfinished; fi`)
	putRepair(t, d+"/unshare", `#!/bin/sh
[ "$1 $2 $3" = '--mount --propagation private' ] || exit 99
shift 3
export PRIVATE=1
exec "$@"`)
	putRepair(t, d+"/mount", `#!/bin/sh
[ "$PRIVATE $1 $2" = '1 --bind /bin/true' ] || exit 99
echo "mask ${3##*/}" >> log
[ ! -f denied ]`)
	putRepair(t, d+"/nft-stub", `#!/bin/sh
echo "nft $*" >> log
[ "$*" = '-j list tables' ] || exit 99
if [ -f broken ]; then echo invalid; else echo '{"nftables":[]}'; fi`)
}

func readyNFT(t *testing.T, d string) {
	t.Helper()
	installTools(t, d)
	if err := os.Rename(d+"/nft-stub", d+"/nft"); err != nil {
		t.Fatal(err)
	}
}

func installFixture(t *testing.T) string {
	t.Helper()
	d := nodeSandbox(t)
	t.Chdir(d)
	t.Setenv("PATH", d)
	installTools(t, d)
	putRepair(t, d+"/systemctl", `#!/bin/sh
echo "systemctl $*" >> log
case "$*" in
 'is-active --quiet fail2ban') [ -f active ] || exit 3;;
 'is-enabled fail2ban') echo enabled;;
 'enable fail2ban') :;;
 'start fail2ban') : > active;;
 'show nftables.service'*)
   if [ -f enabled ]; then echo LoadState=loaded; echo UnitFileState=enabled
   elif [ -f nft ]; then echo LoadState=loaded; echo UnitFileState=disabled
   else echo LoadState=not-found; echo UnitFileState=; fi
   echo ActiveState=inactive;;
 *) exit 99;;
esac`)
	putRepair(t, d+"/apt-get", `#!/bin/sh
echo "apt-get $*" >> log
if [ "$1" = install ]; then
 [ "$PRIVATE:$NEEDRESTART_MODE:$NEEDRESTART_SUSPEND:$DEBIAN_FRONTEND" = 1:l:1:noninteractive ] || exit 98
 case " $* " in *' --no-remove '*' --no-install-recommends '*) :;; *) exit 99;; esac
fi
case " $* " in
 *' update '*) exit 0;;
 *' nftables '*)
   [ ! -f apt-failure ] || exit 100
   [ ! -f no-binary ] || exit 0
   /bin/cp nft-stub nft;;
 *' fail2ban '*) /bin/mkdir -p fail2ban/jail.d && /bin/cp client fail2ban-client || exit 99
   if [ -f defaults ]; then /bin/cp defaults fail2ban/jail.d/defaults-debian.conf; fi;;
 *) exit 99;;
esac`)
	putRepair(t, d+"/client", `#!/bin/sh
echo "client $*" >> log
case "$*" in
 'get sshd actions') echo nftables-multiport;;
 'get sshd action nftables-multiport port') echo "${TEST_PORTS:-32022}";;
 'get sshd action nftables-multiport protocol') echo tcp;;
 'get sshd action nftables-multiport actionstart_on_demand') echo true;;
 'status sshd') if [ -f banned ]; then echo 'Currently banned: 1'; echo 'Banned IP list: 203.0.113.7'; else echo 'Currently banned: 0'; fi;;
 'get sshd banip') if [ -f banned ]; then /bin/cat bans; fi;;
esac`)
	return d
}

func runDependencySetup(t *testing.T, role, d string) (string, error, string) {
	t.Helper()
	var out string
	var err error
	if role != "node" {
		old := masterFail2banDir
		masterFail2banDir = d + "/fail2ban"
		t.Cleanup(func() { masterFail2banDir = old })
		err = SetupMasterFail2ban("32022", role == "doctor")
	} else {
		out, err = runNodeScript(t, d, F2bSetupScript(32022), "192.0.2.1 5555 192.0.2.2 32022")
	}
	b, _ := os.ReadFile(d + "/log")
	log := string(b)
	return out, err, log
}

const ubuntuDefaults = `[DEFAULT]
banaction = nftables
banaction_allports = nftables[type=allports]

[sshd]
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd
enabled = true
`

func TestFail2banUbuntuDefaults(t *testing.T) {
	for _, role := range []string{"master", "node"} {
		for _, custom := range []bool{false, true} {
			d := installFixture(t)
			putRepair(t, d+"/iptables", "#!/bin/sh\necho 'iptables (nf_tables)'\n")
			policy := ubuntuDefaults
			if custom {
				policy += "maxretry = 77\n"
			}
			putRepair(t, d+"/defaults", policy)
			out, err, log := runDependencySetup(t, role, d)
			if (err != nil) != custom || !strings.Contains(log, "apt-get install -y -qq nftables") {
				t.Errorf("%s custom=%v: %v %s", role, custom, err, out)
			}
			if custom && strings.Contains(log, "start fail2ban") {
				t.Errorf("%s custom policy overridden", role)
			}
		}
	}
}

func TestFail2banDependency(t *testing.T) {
	for _, role := range []string{"master", "doctor", "node"} {
		t.Run(role, func(t *testing.T) {
			d := installFixture(t)
			out, err, log := runDependencySetup(t, role, d)
			probe := strings.Index(log, "nft -j list tables")
			if err != nil || role == "node" && strings.TrimSpace(out) != "F2B_OK" || probe < 0 ||
				!strings.Contains(log[:probe], "apt-get install -y -qq nftables") ||
				!strings.Contains(log[probe:], "apt-get install -y -qq fail2ban") ||
				!strings.Contains(log, "systemctl start fail2ban") {
				t.Fatalf("nft must work before Fail2ban can autostart: %v %s\n%s", err, out, log)
			}
			for _, tool := range []string{"systemctl", "deb-systemd-helper", "deb-systemd-invoke", "invoke-rc.d", "update-rc.d", "service"} {
				if !strings.Contains(log[:probe], "mask "+tool+"\n") {
					t.Errorf("unguarded package hook %s: %s", tool, log)
				}
			}
		})
	}
}

func TestFail2banBothPortsAtStart(t *testing.T) {
	for _, ports := range []string{"32022,22", "32022"} {
		d := installFixture(t)
		t.Setenv("TEST_PORTS", ports)
		err := setupMasterFail2ban(d+"/fail2ban", "32022,22", false)
		policy, _ := os.ReadFile(d + "/fail2ban/jail.d/xkit-sshd.local")
		if !strings.Contains(string(policy), "\nport = 32022,22\n") || (err == nil) != (ports == "32022,22") {
			t.Errorf("active ports=%s: %v", ports, err)
		}
	}
}

func TestFail2banUnsafeInstall(t *testing.T) {
	for _, role := range []string{"master", "node"} {
		for _, mode := range []string{"active", "denied", "enabled", "dirty", "broken", "no-binary", "apt-failure"} {
			t.Run(role+"/"+mode, func(t *testing.T) {
				d := installFixture(t)
				putRepair(t, d+"/"+mode, "")
				out, err, log := runDependencySetup(t, role, d)
				if err == nil || strings.Contains(out, "F2B_OK") || strings.Contains(log, "apt-get install -y -qq fail2ban") || strings.Contains(log, "systemctl start") || strings.Contains(log, "systemctl enable") {
					t.Fatalf("unsafe success: %v %s\n%s", err, out, log)
				}
				wantApt := mode == "broken" || mode == "no-binary" || mode == "apt-failure"
				if strings.Contains(log, "apt-get install") != wantApt {
					t.Fatalf("unexpected package operations: %s", log)
				}
			})
		}
	}
}

func checkReadOnlySetup(t *testing.T, log string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if line != "" && !strings.HasPrefix(line, "systemctl is-") && !strings.HasPrefix(line, "client status ") && !strings.HasPrefix(line, "client get ") && line != "nft -j list tables" && line != "nft -j list table inet f2b-table" {
			t.Errorf("unexpected operation: %s", line)
		}
	}
}

func existingInstall(t *testing.T, d string) {
	t.Helper()
	if err := os.MkdirAll(d+"/fail2ban/jail.d", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(d+"/client", d+"/fail2ban-client"); err != nil {
		t.Fatal(err)
	}
	putRepair(t, d+"/active", "")
}

func TestSetupNodeNFTBans(t *testing.T) {
	const rules = `{"nftables":[
 {"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},
 {"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","elem":["203.0.113.7"]}},
 {"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","expr":[
   {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":32022}},
   {"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"drop":null}]}}]}`
	for _, stage := range []string{"existing", "first-start"} {
		for _, tc := range []struct{ name, table string }{
			{"verified", rules},
			{"wrong-port", strings.Replace(rules, "32022", "22", 1)},
			{"wrong-address", strings.Replace(rules, "203.0.113.7", "203.0.113.8", 1)},
		} {
			t.Run(stage+"/"+tc.name, func(t *testing.T) {
				d := installFixture(t)
				if stage == "existing" {
					existingInstall(t, d)
				}
				putRepair(t, d+"/banned", "")
				putRepair(t, d+"/table", tc.table)
				putRepair(t, d+"/nft", `#!/bin/sh
 echo "nft $*" >> log
 case "$*" in
  '-j list tables') echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';;
  '-j list table inet f2b-table') /bin/cat table;;
  *) exit 99;;
 esac`)
				out, err, log := runDependencySetup(t, "node", d)
				ok := tc.name == "verified"
				if (err == nil) != ok || strings.Contains(out, "F2B_OK") != ok {
					t.Errorf("setup: %v %s\n%s", err, out, log)
				}
				cfg, readErr := os.ReadFile(d + "/fail2ban/jail.d/xkit-node-sshd.local")
				if stage == "existing" && !ok {
					checkReadOnlySetup(t, log)
					if !os.IsNotExist(readErr) {
						t.Errorf("unverified jail changed: %s", cfg)
					}
				} else if readErr != nil || !strings.Contains(string(cfg), "\nport = 32022\n") {
					t.Errorf("lost SSH port on disk: %v %s", readErr, cfg)
				}
				if strings.Contains(log, "client set ") || strings.Contains(log, "restart") || strings.Contains(log, "nft -j -f") {
					t.Errorf("unexpected repair: %s", log)
				}
			})
		}
	}
}

func TestFail2banMissingNFTExisting(t *testing.T) {
	for _, role := range []string{"master", "doctor", "node"} {
		for _, mode := range []string{"banned", "empty", "no-table"} {
			t.Run(role+"/"+mode, func(t *testing.T) {
				d := installFixture(t)
				existingInstall(t, d)
				if mode == "no-table" {
					if err := os.Rename(d+"/nft-stub", d+"/nft"); err != nil {
						t.Fatal(err)
					}
					putRepair(t, d+"/banned", "")
				}
				putRepair(t, d+"/"+mode, "")
				out, err, log := runDependencySetup(t, role, d)
				files, _ := os.ReadDir(d + "/fail2ban/jail.d")
				checkReadOnlySetup(t, log)
				if err == nil || strings.Contains(out, "F2B_OK") || len(files) != 0 {
					t.Fatalf("existing nft action accepted or modified: %v %s\n%s", err, out, log)
				}
			})
		}
	}
}

func TestEnsureFail2banNFT(t *testing.T) {
	d := installFixture(t)
	for range 2 {
		if err := EnsureFail2banNFT(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	putRepair(t, d+"/broken", "")
	if err := EnsureFail2banNFT(t.Context()); err == nil {
		t.Fatal("broken nft accepted")
	}
	b, _ := os.ReadFile(d + "/log")
	log := string(b)
	if strings.Count(log, "apt-get install") != 1 || strings.Contains(log, "fail2ban") || strings.Count(log, "nft -j list tables") != 3 {
		t.Fatal(log)
	}
}
