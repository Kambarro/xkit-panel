package nodesapi

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestXrayDNSAfterAWGDefaultMTU(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir + "/db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := tunnel.Params{Transport: tunnel.WSTLS, Host: "192.0.2.1", Port: 23456, UUID: "example", SNI: "node.example", MTU: 1280, ExplicitFamily: true}
	n := camoTarget{id: "n", host: p.Host, port: p.Port, ssh: 22, transport: string(p.Transport)}
	if err = st.UpsertNode(store.Node{ID: n.id, Host: n.host, Port: n.port, SSHPort: n.ssh, Tunnel: n.transport, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	a.ParamsFromCfg = func(string, string, int, string) tunnel.Params { return p }
	old, err := BuildNodeConfig(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.SetNodeLastGoodCfg(n.id, string(old))
	if err = st.UpsertAWGCascade(store.AWGCascade{NodeID: n.id, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetDefaultNodeMTU(1370)
	st.DeleteAWGCascade(n.id)
	fp, err := st.ExitDNSFingerprint(n.id)
	if err != nil {
		t.Fatal(err)
	}
	current := p
	current.MTU = st.NodeMTU(n.id)
	for _, other := range []string{`"tcpMaxSeg": 1240.0`, `"tcpMaxSeg": 1240, "mark": 1`, `"tcpMaxSeg": 10`, `"tcpMaxSeg": "1240"`} {
		foreign := strings.Replace(string(old), `"tcpMaxSeg": 1240`, other, 1)
		st.SetNodeLastGoodCfg(n.id, foreign)
		if a.dnsInboundParams(n.id, foreign, current).MTU != current.MTU {
			t.Errorf("accepted damaged rollback image: %s", other)
		}
	}
	st.SetNodeLastGoodCfg(n.id, string(old))
	st.SetNodeMTU(n.id, 1370)
	if a.dnsInboundParams(n.id, string(old), current).MTU != current.MTU {
		t.Fatal("ignored local override")
	}
	st.SetNodeMTU(n.id, 0)
	prior := a.dnsInboundParams(n.id, string(old), current)
	if prior.MTU != p.MTU {
		t.Fatal("wrong inbound MSS")
	}
	cfg, _ := nodeConfig(prior, nil)
	delete(cfg, "dns")
	target := XrayDNSTarget{node: n, ip: netip.MustParseAddr(n.host), fingerprint: fp, expected: switchHash(cfg), identity: siteHash([]byte("fixture"))}
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	worker, _, _ := strings.Cut(dnsWorker, migrationEntry)
	fixture := `#!/usr/bin/python3 -I
` + web + "\n" + migrationWorker + "\n" + worker + `
root=Path(__file__).parent
XRAY_CONFIG=root/'config.json'
XRAY_BIN=root/'xray'
pid='1'
def trusted(path,directory=False):
    assert root==path or root in path.parents
    return path.is_dir() if directory else path.is_file()
def run(*args, **kw):
    global pid
    if args[0]=='systemctl':
        assert args[1]=='restart'
        pid=str(int(pid)+1)
    else: assert args[0]==str(XRAY_BIN) and '-test' in args
def xray_unit(*args,**kw): return pid
def dns_pid(*args): return pid
def probe_dns(servers): assert servers==['9.9.9.9']
dns_transaction()
`
	t.Setenv("PATH", dir)
	if err := os.WriteFile(dir+"/ssh", []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	list := []string{"9.9.9.9"}
	for _, foreign := range []string{`"tcpMaxSeg": 1241`, `"tcpMaxSeg": 1240, "mark": 1`, `"tcpMaxSeg": "1240"`} {
		if err := os.WriteFile(dir+"/config.json", []byte(strings.Replace(string(old), `"tcpMaxSeg": 1240`, foreign, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := target.Run(t.Context(), a, list, "", nil, nil); err == nil {
			t.Fatal("accepted foreign socket options")
		}
	}
	if err := os.WriteFile(dir+"/config.json", old, 0600); err != nil {
		t.Fatal(err)
	}
	_, stamp, err := target.Run(t.Context(), a, list, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var d *store.ExitDNSDecision
	var good string
	before := store.ExitDNSPolicy{}
	after := store.ExitDNSPolicy{Overrides: map[string][]string{n.id: list}}
	prepare := func(proof store.ExitDNSProof, g string) error {
		good = g
		var e error
		d, e = st.BeginExitDNS(n.id, before, after, nil, proof, g)
		return e
	}
	_, _, err = target.Run(t.Context(), a, list, stamp, func() bool { return true }, func() error { return st.VoteExitDNS(d, before, good) }, prepare)
	if err != nil || d == nil {
		t.Fatal("apply", err)
	}
	if confirmed, err := target.confirmedDNSGood(a, list); err != nil || confirmed != good || siteHash([]byte(confirmed)) != d.Good {
		t.Fatal("pending rollback image lost its original MSS")
	}
	if err = st.ResolveExitDNS(d, good, true); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(dir + "/config.json")
	want, _ := BuildNodeConfig(p, list)
	if err != nil || string(disk) != string(want) || good != string(want) || st.NodeMTU(n.id) != 1370 || st.NodeLastGoodCfg(n.id) != good {
		t.Fatal("DNS changed dormant MTU or published wrong rollback image")
	}
}
