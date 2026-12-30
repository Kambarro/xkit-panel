package firewallapi

import (
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestPublicListenersOnly(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	calls := stub(t, active+site+`9111/udp ALLOW IN Anywhere # XKIT:auto
9111/udp (v6) ALLOW IN Anywhere (v6) # XKIT:auto
9112/tcp ALLOW IN Anywhere
9112/tcp (v6) ALLOW IN Anywhere (v6)
9112/udp ALLOW IN Anywhere
9112/udp (v6) ALLOW IN Anywhere (v6)
`)
	for i, listen := range []string{"127.0.0.2", "::1", "[::1]", "::ffff:127.0.0.1", "LOCALHOST.", "/run/xkit.sock", "@xkit"} {
		if err := st.UpsertInbound(store.Inbound{Tag: listen, Protocol: "vless", Listen: listen, Enabled: true, Port: 9111 + i}); err != nil {
			t.Fatal(err)
		}
	}
	for _, ib := range []store.Inbound{
		{Tag: "hy", Protocol: "hysteria", Listen: "::", Enabled: true, Port: 9111, PublicPort: 9001},
		{Tag: "ss", Protocol: "shadowsocks", Listen: "192.0.2.1", Enabled: true, Port: 9112, Settings: `{"network":"tcp,udp"}`},
		{Tag: "hidden", Protocol: "vless", Enabled: true, Hidden: true, Port: 9211, PublicPort: 443},
	} {
		if err := st.UpsertInbound(ib); err != nil {
			t.Fatal(err)
		}
	}
	if got := a.NeededPorts(); !maps.Equal(got, map[int]string{9111: "udp", 9112: "tcp,udp"}) {
		t.Errorf("ports=%v", got)
	}
	if err := a.Init(); err != nil || calls() != "" {
		t.Fatalf("init: %v, calls=%s", err, calls())
	}
	if got := a.Checks()[0]; got.Status != "ok" {
		t.Fatal(got)
	}
}

func TestUnknownListenerStopsSync(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	calls := stub(t, active+site)
	if err := st.UpsertInbound(store.Inbound{Tag: "test", Protocol: "vless", Enabled: true, Port: 9111}); err != nil {
		t.Fatal(err)
	}
	for _, set := range []string{"enabled=2", "enabled=1,hidden=-1", "hidden=0,listen='unknown'", "listen='0.0.0.0',protocol='unknown'"} {
		if _, err := st.DB().Exec(`UPDATE inbounds SET ` + set); err != nil {
			t.Fatal(err)
		}
		if err := a.Init(); err == nil || calls() != "" {
			t.Errorf("%s: %v, calls=%s", set, err, calls())
		}
	}
}

func TestCoverUsesExactPublicUDPAndNoOtherTCP(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	calls := stub(t, active+site+`31001/tcp ALLOW IN 192.0.2.1 # XKIT:ssh-fallback-random
8443/tcp ALLOW IN Anywhere # XKIT:camo-hy2:abc
9201/tcp ALLOW IN Anywhere # XKIT:cover
`)
	put := func(ib store.Inbound) {
		t.Helper()
		if err := st.UpsertInbound(ib); err != nil {
			t.Fatal(err)
		}
	}
	for _, port := range []int{-1, 0, 22, 80, 443, 8080, 8081, 9443, 62789, 31000, 31001, 65536} {
		if err := a.CoverConflict(port); err == nil {
			t.Errorf("reserved %d", port)
		}
	}
	for _, port := range []int{8443, 9201} {
		if err := a.CoverConflict(port); err != nil {
			t.Errorf("unused %d: %v", port, err)
		}
	}
	hy := store.Inbound{Tag: "h", Protocol: "hysteria2", Port: 8443, Listen: "0.0.0.0", Enabled: true}
	put(hy)
	if err := a.CoverTarget("h", 8443); err != nil {
		t.Fatal(err)
	}
	if a.CoverTarget("h", 9201) == nil || a.CoverTarget("other", 8443) == nil || a.CoverTarget("", 8443) == nil {
		t.Fatal("wrong inbound")
	}
	for _, change := range []func(*store.Inbound){
		func(i *store.Inbound) { i.Enabled = false },
		func(i *store.Inbound) { i.Hidden = true },
		func(i *store.Inbound) { i.Listen = "127.1.1.1" },
		func(i *store.Inbound) { i.Listen = "::1" },
		func(i *store.Inbound) { i.Protocol = "vless" },
	} {
		ib := hy
		change(&ib)
		put(ib)
		if a.CoverTarget("h", 8443) == nil {
			t.Errorf("accepted %+v", ib)
		}
	}
	hy.Protocol = "hysteria"
	put(hy)
	if _, err := st.DB().Exec(`UPDATE awg_server SET port=8443,enabled=1`); err != nil {
		t.Fatal(err)
	}
	if a.CoverTarget("h", 8443) != nil || a.CoverTarget("awg", 8443) == nil {
		t.Error("UDP consumers confused")
	}
	for _, tag := range []string{"tcp", "api-in", "tls-dispatcher"} {
		ib := store.Inbound{Tag: tag, Protocol: "vless", Port: 8443, Enabled: true, Hidden: tag == "tcp", Listen: "127.0.0.1"}
		put(ib)
		if a.CoverConflict(8443) == nil || a.CoverTarget("h", 8443) == nil {
			t.Errorf("missed TCP %s", tag)
		}
		ib.Enabled = false
		put(ib)
		if err := a.CoverTarget("h", 8443); err != nil {
			t.Error(err)
		}
	}
	if _, err := st.DB().Exec(`DROP TABLE inbounds`); err != nil {
		t.Fatal(err)
	}
	if a.CoverConflict(8443) == nil || a.CoverTarget("h", 8443) == nil || calls() != "" {
		t.Fatal("unknown state or UFW mutation")
	}
}

func TestCoverConflictIsNotARepair(t *testing.T) {
	a, _ := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	const rules = "9300/tcp DENY IN Anywhere\n9400/tcp ALLOW IN 192.0.2.1 # XKIT:ssh-fallback-x"
	calls := stub(t, active+rules)
	if err := a.CoverConflict(9300); err != nil {
		t.Errorf("ACL is not a consumer: %v", err)
	}
	if a.CoverConflict(9400) == nil || calls() != "" {
		t.Error("ignored SSH or changed ACL")
	}
	// При нестандартной политике Inspect не дочитывает правила с метками SSH.
	t.Setenv("STATE", "Status: active\nDefault: allow (incoming), deny (outgoing)\n"+rules)
	if a.CoverConflict(9300) == nil || a.CoverConflict(9400) == nil || a.Init() == nil || calls() != "" {
		t.Error("trusted incomplete snapshot")
	}
}

func TestUnixSocketsDoNotConsumePorts(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	calls := stub(t, active+site)
	if err := st.UpsertInbound(store.Inbound{Tag: "h", Protocol: "hysteria2", Port: 9111, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"/run/xkit.sock", "@xkit"} {
		for _, port := range []int{9111, 0} {
			if err := st.UpsertInbound(store.Inbound{Tag: "socket", Protocol: "vless", Port: port, Listen: addr, Enabled: true}); err != nil {
				t.Fatal(err)
			}
			if a.CoverTarget("h", 9111) != nil || a.CoverConflict(9111) != nil || !maps.Equal(a.NeededPorts(), map[int]string{9111: "udp"}) {
				t.Errorf("unexpected consumer: %s port=%d", addr, port)
			}
		}
	}
	if calls() != "" {
		t.Fatal(calls())
	}
}

func TestUnknownSSHBlocksChangesAndCover(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	if err := st.UpsertInbound(store.Inbound{Tag: "h", Protocol: "hysteria2", Port: 9111, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"missing", "failed", "empty", "bad-port", "bad-address"} {
		t.Run(mode, func(t *testing.T) {
			calls := stub(t, active+site+"9203/tcp ALLOW IN Anywhere # XKIT:auto\n")
			switch mode {
			case "missing":
				if err := os.Remove(os.Getenv("PATH") + "/sshd"); err != nil {
					t.Fatal(err)
				}
			case "failed":
				t.Setenv("SSH_ERR", "1")
			case "empty":
				t.Setenv("SSH_CONFIGURED", "")
			case "bad-port":
				t.Setenv("SSH_CONFIGURED", "port 22\nport 0")
			case "bad-address":
				t.Setenv("SSH_CONFIGURED", "port 22\nlistenaddress [::]:bad")
			}
			if c := a.Checks()[0]; c.Status != "warn" || c.Fixable || !strings.Contains(c.Detail, "SSH") {
				t.Error(c)
			}
			for _, err := range []error{a.Init(), a.Sync(), a.CoverTarget("h", 9111), a.CoverConflict(9111)} {
				if err == nil || !strings.Contains(err.Error(), "SSH") {
					t.Errorf("not blocked by SSH: %v", err)
				}
			}
			t.Setenv("STATE", "Status: inactive")
			if a.CoverTarget("h", 9111) == nil || a.CoverConflict(9111) == nil || calls() != "" {
				t.Error("unknown SSH or UFW mutation:", calls())
			}
		})
	}
}

func TestUnlabelledReserveSSH(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	calls := stub(t, active+site+`31002/tcp ALLOW IN Anywhere # XKIT:auto
31001/udp ALLOW IN Anywhere
31001/udp (v6) ALLOW IN Anywhere (v6)
`)
	t.Setenv("SSH_CONFIGURED", "port 31000\nport 31001\nlistenaddress [::]:31002")
	if _, err := st.DB().Exec(`UPDATE awg_server SET port=31001, enabled=1`); err != nil {
		t.Fatal(err)
	}
	if err := a.Init(); err == nil || !strings.Contains(err.Error(), "SSH") || calls() != "" {
		t.Errorf("unprotected reserve: %v, %s", err, calls())
	}
	t.Setenv("STATE", active+site+"31001/udp ALLOW IN Anywhere\n31001/udp (v6) ALLOW IN Anywhere (v6)\n")
	if err := a.Init(); err != nil || calls() != "" {
		t.Errorf("blocked unrelated UDP: %v, %s", err, calls())
	}
	for _, p := range []int{31001, 31002} {
		if err := a.CoverConflict(p); err == nil {
			t.Errorf("missed reserve %d", p)
		}
	}
	if err := st.UpsertInbound(store.Inbound{Tag: "tcp", Protocol: "vless", Port: 31001, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if c := a.Checks()[0]; c.Fixable || !strings.Contains(c.Detail, "SSH") {
		t.Errorf("unsafe repair: %+v", c)
	}
	if err := a.Sync(); err == nil || !strings.Contains(err.Error(), "SSH") || calls() != "" {
		t.Errorf("public TCP on SSH reserve: %v %s", err, calls())
	}
	t.Setenv("SSH_ERR", "1")
	if a.CoverConflict(9111) == nil || a.Sync() == nil || calls() != "" {
		t.Error("unknown reserve or mutation:", calls())
	}
}

func TestCoverAndSSHSurviveAutomaticCleanup(t *testing.T) {
	a, st := newAPI(t)
	if err := st.SetSetting("ssh_port", "31234"); err != nil {
		t.Fatal(err)
	}
	const base = active + site + `8443/tcp ALLOW IN Anywhere # XKIT:camo-hy2:abc
9201/tcp ALLOW IN Anywhere # XKIT:cover
9201/tcp (v6) ALLOW IN Anywhere (v6) # XKIT:cover
9202/tcp ALLOW IN 192.0.2.1 # XKIT:ssh-fallback-x
9202/tcp ALLOW IN Anywhere # XKIT:auto
31234/tcp ALLOW IN Anywhere # XKIT:auto
ispmanager ALLOW IN Anywhere
`
	calls := stub(t, base)
	t.Setenv("SSH_CONFIGURED", "port 2222\nport 9203")
	if err := a.Init(); err != nil || calls() != "" {
		t.Fatalf("protected by Reconcile: %v %s", err, calls())
	}
	if a.CoverConflict(9202) == nil || a.CoverConflict(31234) == nil || a.CoverConflict(9203) == nil || a.CoverConflict(9204) != nil {
		t.Fatal("SSH reserve or unrelated profile")
	}
	for _, owner := range []string{"XKIT:auto", "XKIT:xhttp"} {
		t.Setenv("STATE", base+"9203/tcp ALLOW IN Anywhere # "+owner+"\n")
		if c := a.Checks()[0]; c.Status != "warn" || c.Fixable || !strings.Contains(c.Detail, "SSH") {
			t.Error(owner, c)
		}
		if err := a.Init(); err == nil || !strings.Contains(err.Error(), "SSH") || calls() != "" {
			t.Errorf("%s: %v, %s", owner, err, calls())
		}
		if err := a.Sync(); (err != nil) != (owner == "XKIT:auto") || calls() != "" {
			t.Errorf("sync without UDP: %s: %v, %s", owner, err, calls())
		}
		if _, err := st.DB().Exec(`UPDATE awg_server SET port=9203, enabled=1`); err != nil {
			t.Fatal(err)
		}
		if err := a.Sync(); err == nil || !strings.Contains(err.Error(), "SSH") || calls() != "" {
			t.Errorf("sync with UDP: %s: %v, %s", owner, err, calls())
		}
		if _, err := st.DB().Exec(`UPDATE awg_server SET enabled=0`); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("STATE", base)
	for _, port := range []int{22, 31234, 9202, 9203} {
		if err := st.UpsertInbound(store.Inbound{Tag: "tcp", Protocol: "vless", Enabled: true, Port: port}); err != nil {
			t.Fatal(err)
		}
		if err := a.Sync(); err == nil || !strings.Contains(err.Error(), "SSH") || calls() != "" {
			t.Errorf("%d: %v %s", port, err, calls())
		}
	}
}

func TestCoverWithUFWOff(t *testing.T) {
	a, _ := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	calls := stub(t, "Status: inactive")
	t.Setenv("SSH_CONFIGURED", "port 31001")
	for _, mode := range []string{"inactive", "missing"} {
		if mode == "missing" {
			if err := os.Remove(os.Getenv("PATH") + "/ufw"); err != nil {
				t.Fatal(err)
			}
		}
		if a.CoverConflict(9111) != nil || a.CoverConflict(31001) == nil || a.Init() == nil || calls() != "" {
			t.Errorf("%s: UFW off or SSH reserve ignored", mode)
		}
	}
}

func TestNoAutomaticServiceTCP(t *testing.T) {
	a, st := newAPI(t)
	a.InstalledSSH = func() string { return "31000" }
	calls := stub(t, active+site)
	if err := st.UpsertInbound(store.Inbound{Tag: "tcp", Protocol: "vless", Enabled: true, Port: 62789}); err != nil {
		t.Fatal(err)
	}
	if err := a.Init(); err == nil || calls() != "" {
		t.Errorf("API exposed: %v %s", err, calls())
	}
	if err := a.CoverConflict(8443); err != nil {
		t.Errorf("unrelated conflict: %v", err)
	}
	if c := a.Checks()[0]; c.Fixable || c.Status != "warn" {
		t.Error(c)
	}
}
