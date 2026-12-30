package nodesapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// Real worker exchange and SQLite across a lost reply. Only the transport,
// system services and DNS probes are replaced, all files are per-test.
func TestXrayDNSBridgeWorker(t *testing.T) {
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	worker, _, _ := strings.Cut(dnsWorker, `if __name__ == "__main__":`)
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
        if os.getenv('LOSS')=='restart': os._exit(1)
        pid=str(int(pid)+1)
    else: assert args[0]==str(XRAY_BIN) and '-test' in args
def xray_unit(*args,**kw): return pid
def dns_pid(*args): return pid
def probe_dns(servers): assert servers==(['1.1.1.1','8.8.8.8'] if os.getenv('LOSS')=='same' else ['9.9.9.9'])
receive=receive_dns
def receive_dns():
    msg=receive()
    if os.getenv('LOSS')=='vote' and isinstance(msg,str) and len(msg)>=26: raise ValueError
    return msg
send=print
def print(msg,**kwargs):
    if msg=='applied' and os.getenv('LOSS') in ('power','same'): os._exit(1)
    if msg=='verified' and os.getenv('LOSS')=='early': raise ValueError
    if msg not in ('committed','rolled-back'): send(msg,**kwargs)
dns_transaction()
`
	for _, loss := range []string{"early", "vote", "ack", "power", "same"} {
		t.Run(loss, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("LOSS", loss)
			if err := os.WriteFile(dir+"/ssh", []byte(fixture), 0700); err != nil {
				t.Fatal(err)
			}
			db := dir + "/db"
			st, err := store.Open(db)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { st.Close() }()
			tp := tunnel.Params{Host: "node.example", Transport: tunnel.WSTLS, SNI: "node.example", Port: 23456, UUID: "example", MTU: store.MTUDefault}
			if err = st.UpsertNode(store.Node{ID: "a", Host: tp.Host, Port: tp.Port, Tunnel: string(tp.Transport), Enabled: true}); err != nil {
				t.Fatal(err)
			}
			n := camoTarget{id: "a", host: tp.Host, port: tp.Port, ssh: 22, transport: string(tp.Transport)}
			old, err := BuildNodeConfig(tp, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(dir+"/config.json", old, 0600); err != nil {
				t.Fatal(err)
			}
			st.SetNodeLastGoodCfg("a", string(old))
			fp, err := st.ExitDNSFingerprint("a")
			if err != nil {
				t.Fatal(err)
			}
			cfg, _ := nodeConfig(tp, nil)
			delete(cfg, "dns")
			target := XrayDNSTarget{node: n, ip: netip.MustParseAddr("192.0.2.1"), expected: switchHash(cfg), identity: siteHash([]byte("fixture")), fingerprint: fp}
			a := New(st)
			a.ParamsFromCfg = func(string, string, int, string) tunnel.Params { return tp }
			list := []string{"9.9.9.9"}
			if loss == "same" {
				list = []string{"1.1.1.1", "8.8.8.8"}
			}
			before := store.ExitDNSPolicy{}
			after := store.ExitDNSPolicy{Overrides: map[string][]string{"a": list}}
			_, stamp, err := target.Run(t.Context(), a, list, "", nil, nil)
			if err != nil {
				t.Fatal("preview", err)
			}
			var d *store.ExitDNSDecision
			var good string
			prepare := func(p store.ExitDNSProof, g string) error {
				good = g
				var e error
				d, e = st.BeginExitDNS("a", before, after, nil, p, g)
				return e
			}
			vote := func() error { return st.VoteExitDNS(d, before, good) }
			_, _, err = target.Run(t.Context(), a, list, stamp, func() bool { return true }, vote, prepare)
			if !errors.Is(err, ErrDNSUnconfirmed) || d == nil || d.Voted != (loss == "vote" || loss == "ack") {
				t.Fatal("lost response", err)
			}
			if err = st.Close(); err != nil {
				t.Fatal(err)
			}
			st, err = store.Open(db)
			if err != nil {
				t.Fatal(err)
			}
			a.Store = st
			d, err = st.ReadExitDNSDecision("a")
			if err != nil {
				t.Fatal(err)
			}
			if got, e := st.EffectiveExitDNS("a"); e != nil || len(got) != 0 || st.NodeLastGoodCfg("a") != string(old) {
				t.Fatal("premature publication")
			}
			if loss == "power" || loss == "same" {
				if (d.Old == d.Candidate) != (loss == "same") {
					t.Fatal("unexpected file hashes")
				}
				if _, _, err := target.InspectDNS(t.Context(), a, d, list); !errors.Is(err, ErrDNSUnconfirmed) {
					t.Fatal("read-only inspect accepted incomplete exchange", err)
				}
				if b, e := os.ReadFile(dir + "/config.json"); e != nil || string(b) != good {
					t.Fatal("candidate changed before reconciliation", e)
				}
				image, e := os.Stat(dir + "/.xkit-camo-" + d.Op + "/config.json")
				if e != nil {
					t.Fatal(e)
				}
				if loss == "power" {
					t.Setenv("LOSS", "restart")
					if _, _, e := target.ReconcileDNS(t.Context(), a, d, list); !errors.Is(e, ErrDNSUnconfirmed) {
						t.Fatal("failed restart accepted", e)
					}
					if b, e := os.ReadFile(dir + "/config.json"); e != nil || string(b) != string(old) {
						t.Fatal("reapplied candidate", e)
					}
					t.Setenv("LOSS", "")
				}
				if out, _, e := target.ReconcileDNS(t.Context(), a, d, list); e != nil || out.Outcome != "restored" {
					t.Fatal("lost exchange", out, e)
				}
				if now, e := os.Stat(dir + "/config.json"); e != nil || !os.SameFile(image, now) {
					t.Fatal("original inode was not restored", e)
				}
			}
			out, restored, err := target.InspectDNS(t.Context(), a, d, list)
			if err != nil || restored != good || (out.Outcome == "committed") != (loss == "ack") {
				t.Fatal("inspect", out.Outcome, err)
			}
			if err = st.ResolveExitDNS(d, restored, out.Outcome == "committed"); err != nil {
				t.Fatal(err)
			}
			disk, err := os.ReadFile(dir + "/config.json")
			if err != nil || st.NodeLastGoodCfg("a") != string(disk) {
				t.Fatal("backup differs from worker file", err)
			}
		})
	}
}

func TestXrayDNSRecoveryEvidence(t *testing.T) {
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	worker, _, _ := strings.Cut(dnsWorker, `if __name__ == "__main__":`)
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", web+"\n"+migrationWorker+"\n"+worker+`
XRAY_CONFIG=Path.cwd()/'config.json'
def trusted(path,directory=False):
    assert Path.cwd() in path.parents
    return path.is_dir() if directory else path.is_file()
old=b'{"dns":{"queryStrategy":"UseIPv4","servers":["1.1.1.1"]}}'
servers=['9.9.9.9']
_,new=dns_candidate(old,servers)
op='A'*26
journal=Path.cwd()/'.xkit-dns-intent'
pending,done=reality_paths(op)
def outcome(raw):
    return dns_outcome([op,digest(old),digest(new)],journal,raw,servers)
def reject(raw):
    try: outcome(raw)
    except (ValueError,CamoError): return
    raise AssertionError('missing or conflicting evidence accepted')
assert 'dns_outcome' in globals(), 'no read-only decision check'
assert outcome(old)=='reverted'
reject(new)
pending.mkdir(mode=0o700)
(pending/'config.json').write_bytes(old)
reject(old)
reject(new)
pending.rename(done)
assert outcome(new)=='committed'
reject(old)
reject(new+b' ')
journal.write_text(json.dumps(['B'*26,[],digest(old),digest(new)]))
reject(new)
journal.unlink()
(done/'config.json').write_bytes(old+b' ')
reject(new)
`)
	cmd.Dir = t.TempDir()
	if log, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, log)
	}
}

func TestXrayDNSVoteFinalRollback(t *testing.T) {
	calls := 0
	err := dnsVote(context.Background(), false, io.Discard, bufio.NewScanner(strings.NewReader("applied\nverified\nrolled-back\n")), "op", func() bool { return true }, func() error { calls++; return nil })
	if calls != 1 || !errors.Is(err, ErrDNSReverted) {
		t.Fatal("worker confirmed rollback after affirmative vote", calls, err)
	}
}
