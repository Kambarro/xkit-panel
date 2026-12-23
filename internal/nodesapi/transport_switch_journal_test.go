package nodesapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestSwitchGrantOwnership(t *testing.T) {
	_, source, ok := strings.Cut(switchWorker, "def retire_access(")
	if !ok {
		t.Fatal("missing grant handler")
	}
	source, _, ok = strings.Cut(source, "def wait_for(")
	if !ok {
		t.Fatal("missing grant boundary")
	}
	program := `import re
from contextlib import ExitStack
from pathlib import Path
def require(ok): assert ok
def reality_paths(op): return Path('pending'),Path('done')
def trusted(path,*args): return path.is_file()
def listeners(protocol):return [(9443,'another-owner')]
def locked_action(before,i,lease):
    assert i==1
    return {},([],[])
peer,local,ssh_port,proto='192.0.2.1','192.0.2.2','22002','tcp'
Path('done').mkdir()
def retire_access(` + source + `
for old,protocol,proof,remove in [(22,'tcp',True,False),(22002,'tcp',True,False),(443,'tcp',True,False),
        (8443,'tcp',False,False),(9443,'tcp',True,False),(443,'udp',True,True),(8443,'tcp',True,True)]:
    body=f'{local} {old}/{protocol} ALLOW IN {peer}'
    before={},([] ,[(body,'XKIT:transport-'+'A'*26)])
    Path('done/grant').write_text(body if proof else 'another endpoint')
    previous={'port':old,'protocol':'hysteria' if protocol=='udp' else 'vless'}
    after=retire_access(before,previous,8444,ExitStack(),[None])
    assert (after!=before)==remove,(old,protocol,proof)
`
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-c", program)
	cmd.Dir = t.TempDir()
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%v: %s", e, out)
	}
}

func TestSwitchJournalBinding(t *testing.T) {
	st := providerStore(t)
	a := New(st)
	ctx := t.Context()
	n, e := a.camoNode(ctx, "a")
	if e != nil {
		t.Fatal(e)
	}
	s := &switchState{n: n, mtu: st.NodeMTU(n.id)}
	next := n
	next.port, next.transport, next.config = 8443, "ws-tls", `{"transport":"ws-tls"}`
	good := `{"inbounds":[]}`
	p := switchIntent{Op: rand.Text(), Port: next.port, Transport: tunnel.WSTLS, Next: siteHash([]byte(next.config)), Candidate: siteHash([]byte(good))}
	if e := a.changeSwitch(ctx, s, "", p.value()); e != nil {
		t.Fatal(e)
	}
	if e := a.saveSwitch(ctx, s, p, next, good, false); e != nil {
		t.Fatal(e)
	}
	wrong := next
	wrong.port++
	if a.saveSwitch(ctx, s, p, wrong, good, true) == nil {
		t.Fatal("published a different port with the same config digest")
	}
	for _, query := range []string{`UPDATE nodes SET ssh_port=2233 WHERE id='a'`, `UPDATE nodes SET mtu=1100 WHERE id='a'`, `UPDATE nodes SET last_good_cfg='changed' WHERE id='a'`, `UPDATE settings SET value='other intent' WHERE key='site_migration_pending:a'`, `INSERT INTO settings(key,value) VALUES('node_path_v1:a','{"Mode":"auto"}')`} {
		if _, e := st.DB().Exec(query); e != nil {
			t.Fatal(e)
		}
		if a.saveSwitch(ctx, s, p, next, good, true) == nil {
			t.Fatalf("accepted concurrent edit: %s", query)
		}
		if _, e := st.DB().Exec(`UPDATE nodes SET ssh_port=?,mtu=0,last_good_cfg='' WHERE id='a'`, n.ssh); e != nil {
			t.Fatal(e)
		}
		if e := st.SetSetting(sitePendingPrefix+n.id, p.value()); e != nil {
			t.Fatal(e)
		}
		if _, e := st.DB().Exec(`DELETE FROM settings WHERE key='node_path_v1:a'`); e != nil {
			t.Fatal(e)
		}
	}
	conn, e := st.DB().Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	limited, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.saveSwitch(limited, s, p, next, good, true) }()
	select {
	case err := <-done:
		if err == nil || limited.Err() == nil {
			t.Fatal("ignored context")
		}
	case <-time.After(time.Second):
		t.Fatal("save blocked on busy connection")
	}
	conn.Close()
	if e := a.saveSwitch(ctx, s, p, next, good, true); e != nil || SiteMigrationPending(st, n.id) {
		t.Fatal("cannot finalize original operation", e)
	}
	if a.changeSwitch(ctx, s, p.value(), "") == nil {
		t.Fatal("replayed an obsolete transaction")
	}
}

func TestSwitchRecoveredSecrets(t *testing.T) {
	for _, tr := range []tunnel.Transport{tunnel.TCPReality, tunnel.XHTTPReality, tunnel.GRPCTLS, tunnel.WSTLS, tunnel.Hysteria2} {
		t.Run(string(tr), func(t *testing.T) {
			s := &switchState{n: camoTarget{id: "test", host: "node.example.org", config: `{"siteManaged":true}`}, site: true, uuid: "example-uuid", sni: "node.example.org", mtu: 1280}
			p := switchIntent{Transport: tr, Port: 8444, Share: realityNetwork(string(tr)) != ""}
			if p.Share {
				p.Port = 443
			}
			tp := s.switchParams(tr, p.Port, p.Share)
			if p.Share {
				tp.PublicKey, tp.PrivateKey, tp.ShortID = "public", "private", "short"
			}
			if tr == tunnel.Hysteria2 {
				tp.Hy2Pass, tp.Hy2Obfs = "password", "mask"
			}
			next := s.switchTarget(tp)
			p.Next = siteHash([]byte(next.config))
			ib, _ := tp.NodeInbound()
			ob, _ := tp.MasterOutbound(s.n.id)
			raw, _ := json.Marshal(map[string]any{"inbounds": []any{ib}})
			got, e := s.committedTarget(p, string(raw), ob)
			if e != nil || got != next {
				t.Fatal("failed to reproduce the original candidate")
			}
			p.Port++
			if _, e := s.committedTarget(p, string(raw), ob); e == nil {
				t.Fatal("changed endpoint accepted")
			}
		})
	}
}
