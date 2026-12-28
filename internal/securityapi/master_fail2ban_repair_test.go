package securityapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestMasterFail2banRepairableJSON(t *testing.T) {
	for _, s := range []any{&Fail2banState{}, &NodeFirewall{}} {
		data, _ := json.Marshal(s)
		var object map[string]any
		json.Unmarshal(data, &object)
		if _, ok := object["repairable"]; ok {
			t.Errorf("%T: false must be omitted", s)
		}
		json.Unmarshal([]byte(`{"repairable":true}`), s)
		field := reflect.ValueOf(s).Elem().FieldByName("Repairable")
		if !field.IsValid() || !field.Bool() {
			t.Errorf("%T lacks repairable", s)
		}
	}
}
func repairFixture(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	oldDir, oldPort := masterFail2banDir, masterPortFile
	t.Cleanup(func() { masterFail2banDir, masterPortFile = oldDir, oldPort })
	masterFail2banDir = d
	masterPortFile = func() string { return "32123" }
	t.Setenv("PATH", d)
	t.Setenv("D", d)
	t.Setenv("MODE", "")
	t.Setenv("SSH22", "1")
	if err := os.Mkdir(d+"/jail.d", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"systemctl", "fail2ban-client", "nft", "ss", "dpkg-query"} {
		putRepair(t, d+"/"+name, `#!/bin/sh
cmd="${0##*/} $*"
echo "$cmd" >> "$D/trace"
port=22
if [ -f "$D/new" ]; then
 port=32123
 [ "$SSH22" != 1 ] || port=32123,22
 [ "$MODE" != unchanged ] || port=22
fi
case "$cmd" in
 'dpkg-query -W -f=${Conffiles} fail2ban')
   [ "$MODE" != custom-package ] || exit 1
   case $MODE in missing-*) echo " $D/${MODE#missing-} d41d8cd98f00b204e9800998ecf8427e";; esac
   for name in jail.conf jail.d/defaults-debian.conf action.d/nftables.conf filter.d/sshd.conf; do
     sum=$(/usr/bin/md5sum "$D/$name") || exit 1
     echo " $D/$name ${sum%% *}"
   done;;
 'fail2ban-client -t') if [ "$MODE" = appeared ];then echo '[sshd]' > "$D/jail.local";fi; [ "$MODE" != config ] || [ ! -f "$D/jail.d/zz-xkit-sshd-ports.local" ];;
 'fail2ban-client reload sshd')
   if [ -f "$D/jail.d/zz-xkit-sshd-ports.local" ]; then
    case $MODE in reload|ban-rollback) exit 1;; esac
    : > "$D/new"
    if [ "$MODE" = replaced ];then echo owner > "$D/jail.d/zz-xkit-sshd-ports.local"; exit 1;fi
   else
    [ "$MODE" != broken ] || exit 1
    /bin/rm -f "$D/new"
   fi;;
 'systemctl is-active --quiet fail2ban') exit 0;;
 'systemctl is-enabled fail2ban') echo enabled;;
 'fail2ban-client get sshd action nftables-multiport _startOnDemand') exit 1;;
 'fail2ban-client get sshd action nftables-multiport actionstart_on_demand') echo true;;
 'fail2ban-client status sshd')
   [ "$MODE" != empty ] || exit 0
   if [ "$MODE" = lost ] && [ -f "$D/new" ] || [ "$MODE" = pending ];then echo 'Currently banned: 0'; exit;fi
   case $MODE in
     ban-current|ban-direct|ban-rollback) if [ -f "$D/jail.d/zz-xkit-sshd-ports.local" ] && [ ! -f "$D/new" ]; then extra=1; fi;;
     ban-mid) if [ -f "$D/new" ] && [ ! -f "$D/changed" ]; then extra=1; fi;;
     ban-kept|ban-nft) if [ -f "$D/jail.d/zz-xkit-sshd-ports.local" ]; then extra=1; fi;;
   esac
   if [ "$extra" = 1 ]; then echo 'Currently banned: 2'; echo 'Banned IP list: 192.0.2.3 192.0.2.4';
   else echo 'Currently banned: 1'; echo 'Banned IP list: 192.0.2.3'; fi;;
 'fail2ban-client get sshd actions') if [ "$MODE" = multiple ] || [ "$MODE" = mixed-drift ];then echo 'actions: nftables-multiport, mail';exit;fi; echo 'actions: nftables-multiport';;
 'fail2ban-client get sshd action nftables-multiport port') echo "$port";;
 'fail2ban-client get sshd action nftables-multiport protocol') if [ "$MODE" = udp ] && [ -f "$D/new" ];then echo udp;else echo tcp;fi;;
 'ss -H -ltnpe -O')
   case $MODE in no-ss) exit 1;; foreign) echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd-fake",pid=7,fd=3))';; esac
   echo 'LISTEN 0 128 [::]:32123 [::]:* users:(("sshd",pid=7,fd=4))'
   if [ "$SSH22" = 1 ]; then echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))'; fi;;
 'nft -j list tables') case $MODE in pending|absent) echo '{"nftables":[]}'; exit;; esac; echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';;
 'nft -j list table inet f2b-table')
  case $MODE in stale|broken|mixed-drift) port=22;; esac
  printf '{"nftables":[{"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},{"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","elem":["192.0.2.3"]}},{"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[%s]}}},{"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"reject":{"type":"icmp","expr":"port-unreachable"}}]}}]}' "$port";;
 *) echo UNEXPECTED >> "$D/trace"; exit 99;;
esac`)
	}
	for _, dir := range []string{"action.d", "filter.d"} {
		if err := os.Mkdir(d+"/"+dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	putRepair(t, d+"/jail.conf", "[sshd]\nport = ssh\n")
	putRepair(t, d+"/jail.d/defaults-debian.conf", "[sshd]\nenabled = true\nbackend = systemd\n")
	putRepair(t, d+"/action.d/nftables.conf", "[Definition]\n")
	putRepair(t, d+"/filter.d/sshd.conf", "[Definition]\n")
	return d
}

func putRepair(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestMasterFail2banNFTDrift(t *testing.T) {
	d := repairFixture(t)
	putRepair(t, d+"/new", "")
	for _, mode := range []string{"stale", "ok"} {
		t.Setenv("MODE", mode)
		s := masterProtection(t.Context(), "32123")
		if s.Protected != (mode == "ok") || !s.PortMatch || (mode == "stale" && !strings.Contains(s.Detail, "nft")) {
			t.Errorf("%s: %+v", mode, s)
		}
	}
}
func TestMasterFail2banNFTRuleOrder(t *testing.T) {
	d := repairFixture(t)
	putRepair(t, d+"/new", "")
	script, err := os.ReadFile(d + "/nft")
	if err != nil {
		t.Fatal(err)
	}
	putRepair(t, d+"/nft", strings.Replace(string(script), `{"rule":`, `{"rule":{"chain":"f2b-chain","expr":['"$MODE"']}},{"rule":`, 1))
	for _, expr := range []string{`{"accept":null}`, `{"return":null}`, `{"goto":{"target":"other"}}`, `{"vmap":{}}`, `{"drop":null}`} {
		t.Setenv("MODE", expr)
		s := inspectMasterAt(t.Context(), "32123", d, "")
		if !s.PortMatch || s.Protected != (expr == `{"drop":null}`) || s.Protected != (s.report.NFT == "verified") {
			t.Errorf("%s: %s %s", expr, s.report.NFT, s.Detail)
		}
	}
}
func TestMasterFail2banDemand(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	d := repairFixture(t)
	putRepair(t, d+"/new", "")
	for _, mode := range []string{"pending", "absent"} {
		t.Setenv("MODE", mode)
		s := MasterFail2ban(t.Context(), st)
		if s.Protected || s.Repairable || !s.PortMatch || (mode == "pending") != strings.Contains(s.Detail, "первого бана") {
			t.Errorf("%s: %+v", mode, s)
		}
	}
}
func TestMasterFail2banRepairEligibility(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	d := repairFixture(t)
	putRepair(t, d+"/jail.local", legacyNodeJail)
	s := MasterFail2ban(t.Context(), st)
	if !s.Repairable || s.Protected || s.PortMatch {
		t.Errorf("legacy: %+v", s)
	}
	putRepair(t, d+"/jail.local", legacyNodeJail+"ignoreip = 192.0.2.0/24\n")
	if s := MasterFail2ban(t.Context(), st); s.Repairable {
		t.Error("foreign policy accepted")
	}
}
func TestMasterFail2banRepair(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"legacy", "debian", "pending", "xkit"} {
		t.Run(mode, func(t *testing.T) {
			d := repairFixture(t)
			t.Setenv("MODE", mode)
			file, body := "jail.d/defaults-debian.conf", "[sshd]\nenabled = true\nbackend = systemd\n"
			want := "32123,22"
			switch mode {
			case "legacy":
				file, body = "jail.local", legacyNodeJail
			case "xkit":
				file, body = "jail.d/xkit-sshd.local", "[sshd]\nenabled = true\nport = 22\nbackend = systemd\nmode = aggressive\nmaxretry = 5\nfindtime = 10m\nbantime = 5m\nbantime.increment = true\nbantime.factor = 12\n"
			case "debian":
				t.Setenv("SSH22", "0")
				want = "32123"
			}
			putRepair(t, d+"/"+file, body)
			if err := RepairMasterFail2ban(st); err != nil {
				t.Fatal(err)
			}
			read := func(name string) string {
				b, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			if read(d+"/"+file) != body || read(d+"/jail.d/zz-xkit-sshd-ports.local") != "[sshd]\nport = "+want+"\n" {
				t.Fatal("wrong policy")
			}
			backups, _ := filepath.Glob(d + "/jail.d/.xkit-f2b-backup-*/" + filepath.Base(file))
			if len(backups) != 1 || read(backups[0]) != body {
				t.Fatal("missing backup")
			}
			s := MasterFail2ban(t.Context(), st)
			if !s.PortMatch || s.Protected != (mode != "pending") || s.Repairable {
				t.Fatalf("after: %+v", s)
			}
			trace := read(d + "/trace")
			if strings.Contains(trace, "UNEXPECTED") || strings.Count(trace, "fail2ban-client reload sshd") != 1 || !strings.Contains(trace, "fail2ban-client -t") {
				t.Fatal(trace)
			}
		})
	}
}

// Имитируем сохранение старого правила после reload и замену nft по handle.
func repairNFTFixture(t *testing.T, d string) {
	t.Helper()
	putRepair(t, d+"/nft", `#!/bin/sh
echo "nft $*" >> "$D/trace"
case "$*" in
 '-j list tables') echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';;
 '-j list table inet f2b-table')
   port=22
   if [ -f "$D/changed" ] || [ "$MODE" = ban-direct ] && [ -f "$D/new" ]; then port='{"set":[22,32123]}'; fi
   extra=
   if [ -f "$D/jail.d/zz-xkit-sshd-ports.local" ]; then
     case $MODE in
       ban-current|ban-direct|ban-rollback|ban-nft) if [ ! -f "$D/new" ];then extra=',"192.0.2.4"';fi;;
       ban-mid) if [ -f "$D/new" ] && [ ! -f "$D/changed" ];then extra=',"192.0.2.4"';fi;;
       ban-kept) extra=',"192.0.2.4"';;
     esac
   fi
   printf '{"nftables":[{"table":{"family":"inet","name":"f2b-table","handle":1}},{"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","handle":2,"hook":"input","type":"filter"}},{"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","handle":3,"elem":["192.0.2.3"%s]}},{"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","handle":4,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%s}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"drop":null}]}}]}' "$extra" "$port";;
 '-j -f -')
   /bin/cat >/dev/null
   if [ ! -f "$D/changed" ]; then
     : > "$D/changed"
     [ "$MODE" != race ] && [ "$MODE" != undo-failed ]
   else
     [ "$MODE" != undo-failed ] || exit 1
     /bin/rm "$D/changed"
     if [ "$MODE" = race ]; then
       echo owner > "$D/foreign"
       /bin/mv "$D/foreign" "$D/jail.d/zz-xkit-sshd-ports.local"
     fi
   fi;;
 *) exit 99;;
esac`)
}

func TestMasterFail2banNewBans(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"ban-current", "ban-direct", "ban-rollback", "ban-mid", "ban-nft", "ban-kept"} {
		t.Run(mode, func(t *testing.T) {
			d := repairFixture(t)
			repairNFTFixture(t, d)
			t.Setenv("MODE", mode)
			err := RepairMasterFail2ban(st)
			trace, _ := os.ReadFile(d + "/trace")
			if mode == "ban-kept" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "откат не подтверждён") || strings.Count(string(trace), "fail2ban-client reload sshd") != 2 {
				t.Errorf("lost ban: %v", err)
			}
			if strings.Contains(string(trace), "nft -j -f -") != (mode == "ban-mid") {
				t.Error("unexpected nft transaction")
			}
		})
	}
}

func TestMasterFail2banRollbackStopsOnConflict(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"race", "undo-failed"} {
		t.Run(mode, func(t *testing.T) {
			d := repairFixture(t)
			repairNFTFixture(t, d)
			t.Setenv("MODE", mode)
			err := RepairMasterFail2ban(st)
			trace, _ := os.ReadFile(d + "/trace")
			body, _ := os.ReadFile(d + "/jail.d/zz-xkit-sshd-ports.local")
			if mode == "race" && string(body) != "owner\n" {
				t.Errorf("foreign file lost: %q", body)
			}
			if err == nil || !strings.Contains(err.Error(), "откат не подтверждён") || strings.Count(string(trace), "nft -j -f -") != 2 ||
				strings.Count(string(trace), "fail2ban-client -t") != 1 || strings.Count(string(trace), "fail2ban-client reload sshd") != 1 {
				t.Fatalf("%v: %s", err, trace)
			}
		})
	}
}

func TestMasterFail2banRollbackNoReplace(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "owner.local")
	putRepair(t, path, "first")
	var saved string
	err := withdrawMasterDropIn(path, d, func(moved string) bool {
		saved = moved
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("original path not captured")
		}
		putRepair(t, path, "second")
		return false
	})
	first, _ := os.ReadFile(saved)
	second, _ := os.ReadFile(path)
	if err == nil || !strings.Contains(err.Error(), saved) || string(first) != "first" || string(second) != "second" {
		t.Fatalf("%v: saved=%q current=%q", err, first, second)
	}
}

func TestMasterFail2banRollback(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"config", "reload", "unchanged", "stale", "udp", "lost", "broken", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			d := repairFixture(t)
			t.Setenv("MODE", mode)
			err := RepairMasterFail2ban(st)
			if err == nil {
				t.Fatal("false success")
			}
			path := d + "/jail.d/zz-xkit-sshd-ports.local"
			trace, _ := os.ReadFile(d + "/trace")
			if mode == "replaced" {
				b, _ := os.ReadFile(path)
				if string(b) != "owner\n" || !strings.Contains(err.Error(), "откат не подтверждён") {
					t.Fatal(err, string(b))
				}
				return
			}
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				t.Fatalf("left drop-in: %v", err)
			}
			if mode == "broken" {
				if !strings.Contains(err.Error(), "откат не подтверждён") {
					t.Fatal(err)
				}
				return
			}
			reloads := 2
			if mode == "config" {
				reloads = 0
			}
			if !strings.Contains(err.Error(), "откат проверен") || strings.Count(string(trace), "fail2ban-client -t") != 2 || strings.Count(string(trace), "fail2ban-client reload sshd") != reloads || !strings.Contains(string(trace)[strings.LastIndex(string(trace), "fail2ban-client -t"):], "nft -j list table inet f2b-table") {
				t.Errorf("%v: %s", err, trace)
			}
			if _, e := os.Stat(d + "/new"); !os.IsNotExist(e) {
				t.Error("not rolled back")
			}
		})
	}
}
func TestMasterFail2banRefusesUnsafe(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"no-ss", "empty", "foreign", "custom-package", "multiple", "symlink", "mismatch", "absent", "custom", "custom-filter", "appeared",
		"missing-filter.d/common.conf", "missing-paths-debian.conf", "missing-action.d/nftables-multiport.conf", "missing-jail.d/package.conf"} {
		t.Run(mode, func(t *testing.T) {
			d := repairFixture(t)
			t.Setenv("MODE", mode)
			switch mode {
			case "symlink":
				if err := os.Symlink(d+"/other", d+"/jail.local"); err != nil {
					t.Fatal(err)
				}
			case "custom":
				putRepair(t, d+"/jail.d/owner.local", "[DEFAULT]\nbantime = 1h\n")
			case "custom-filter":
				putRepair(t, d+"/filter.d/common.conf", "[DEFAULT]\nknown = owner\n")
			case "mismatch":
				masterPortFile = func() string { return "33333" }
			}
			err := RepairMasterFail2ban(st)
			log, _ := os.ReadFile(d + "/trace")
			if err == nil || strings.Contains(string(log), "reload") || mode != "appeared" && strings.Contains(string(log), "fail2ban-client -t") {
				t.Errorf("%v: %s", err, log)
			}
			if _, err := os.Lstat(d + "/jail.d/zz-xkit-sshd-ports.local"); !os.IsNotExist(err) {
				t.Error("unsafe overlay")
			}
		})
	}
}
func TestMasterFail2banDoctorVsBootstrap(t *testing.T) {
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	d := repairFixture(t)
	putRepair(t, d+"/new", "")
	t.Setenv("MODE", "pending")
	if err := setupMasterFail2ban(d, "32123", true); err != nil {
		t.Errorf("standard bootstrap: %v", err)
	}
	if s := MasterFail2ban(t.Context(), st); s.Protected || s.Repairable || !s.PortMatch {
		t.Errorf("pending: %+v", s)
	}
	t.Setenv("MODE", "mixed-drift")
	if s := MasterFail2ban(t.Context(), st); s.Protected || s.Repairable || !s.PortMatch {
		t.Errorf("mixed: %+v", s)
	}
	if err := os.Remove(d + "/nft"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MODE", "pending")
	if s := MasterFail2ban(t.Context(), st); s.Protected || s.Repairable {
		t.Errorf("unavailable: %+v", s)
	}
}
