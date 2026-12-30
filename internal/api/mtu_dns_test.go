package api

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Run the actual exchange and undo against a private file. Only the unit,
// path trust root and SSH transport are local doubles.
func mtuTestWorker(t *testing.T, path string) {
	t.Helper()
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	t.Setenv("MTU_STUB_SSH", ssh)
	t.Setenv("MTU_WORKER_FILE", path)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(`#!/usr/bin/python3 -I
import builtins, json, os, shlex, sys
from pathlib import Path
remote=sys.argv[-1]
path=Path(os.environ['MTU_WORKER_FILE'])
saved=path.with_suffix('.readback')
if remote.startswith('exec /usr/bin/python3 -I -c '):
    args=shlex.split(remote)
    assert len(args)==5 and args[:4]==['exec','/usr/bin/python3','-I','-c']
    program, sep, body=args[4].rpartition('signal.signal(signal.SIGALRM, input_timeout)')
    assert sep
    exchange='prepare_xray(original, new.encode()' in body
    loss=os.getenv('MTU_LOSS')
    exec(program)
    XRAY_CONFIG=path
    pidfile=path.with_suffix('.pid')
    pid=int(pidfile.read_text()) if pidfile.exists() else 1
    def trusted(p,directory=False):
        assert p==path.parent or path.parent in p.parents
        return p.is_dir() if directory else p.is_file()
    def run(*args,**kw):
        global pid
        if args[0]=='systemctl':
            assert args[1]=='restart'
            pid+=1
            pidfile.write_text(str(pid))
        else: assert args[0]==str(XRAY_BIN) and '-test' in args
    def xray_unit(*args,**kw):
        if not exchange and loss=='inactive': raise CamoError('inactive')
        return pid
    if loss:
        with path.with_suffix('.trace').open('a') as trace:
            trace.write('apply\n' if exchange else 'inspect\n')
        if not exchange and loss=='offline': sys.exit(255)
        if exchange and loss=='reverted':
            prepare=prepare_xray
            def prepare_xray(*args):
                prepare(*args)
                def refuse(): raise ValueError
                return refuse
        def print(*args, **kw):
            if exchange and args[0]=='committed':
                pending,done=reality_paths(op)
                assert done.is_dir() and not pending.exists()
                if loss=='wrong-op': done.rename(done.with_name(done.name+'A'))
                if loss=='pending': pending.mkdir()
                if loss=='wrong-old': (done/'config.json').write_bytes(b'{}')
                if loss=='wrong-new': path.write_bytes(b'{}')
                if loss=='old-file-only':
                    (done/'config.json').replace(path)
                    done.rmdir()  # The worker PID is still serving the new MSS.
                if loss=='same-bytes':
                    copy=path.with_suffix('.copy')
                    shutil.copy2(path,copy)
                    copy.replace(path)
                if loss=='changed-pid': pidfile.write_text(str(pid+1))
                sys.exit(255)  # Lost immediately after undo.pop_all().
            builtins.print(*args,**kw)
    elif os.getenv('MTU_NODE_CONFIG')==str(path): saved.write_bytes(path.read_bytes())
    try: exec(sep+body)
    finally: saved.unlink(missing_ok=True)
elif remote=='cat /usr/local/etc/xray/config.json' and saved.exists():
    def mss(p):return json.loads(p.read_bytes())['inbounds'][0]['streamSettings'].get('sockopt')
    sys.stdout.buffer.write((path if mss(path)==mss(saved) else saved).read_bytes())
else:
    os.execv(os.environ['MTU_STUB_SSH'],sys.argv)
`), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestMTULostCommitReply(t *testing.T) {
	for _, loss := range []string{"committed", "reverted", "wrong-op", "pending", "wrong-old", "wrong-new", "old-file-only", "same-bytes", "inactive", "changed-pid", "offline"} {
		t.Run(loss, func(t *testing.T) {
			const id = "node-mtu"
			s, st, _ := setupMTUApplyTest(t, 1280)
			n := s.getNode(id)
			tp := s.paramsFromCfg(n.Tunnel, n.Host, n.Port, n.TunnelCfg)
			if err := s.replaceMasterOutbound(id, tp); err != nil {
				t.Fatal(err)
			}
			path := os.Getenv("MTU_NODE_CONFIG")
			old, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			st.SetNodeLastGoodCfg(id, string(old))
			t.Setenv("MTU_LOSS", loss)
			w := httptest.NewRecorder()
			s.setNodeMTU(w, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`)))
			if w.Code != 202 {
				t.Fatal(w.Code)
			}
			failed, msg := pollApplyDone(t, id)
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			wantMTU, wantGood := 1340, string(old)
			switch loss {
			case "committed":
				wantGood = string(got)
				tp.MTU = wantMTU
				if failed || verifyConfigMTU(got, "inbounds", "vless-tunnel", tp) != nil {
					t.Error("потерян подтверждённый результат", msg)
				}
			case "reverted":
				wantMTU = 1280
				if !failed || string(got) != string(old) || strings.Contains(msg, "неизвестен") {
					t.Error("не распознан возврат ноды", msg)
				}
			default:
				if !failed || !strings.Contains(msg, "неизвестен") {
					t.Error("неопределённый итог не обозначен", msg)
				}
			}
			if st.NodeMTU(id) != wantMTU || s.masterOutboundMTU(id) != wantMTU || st.NodeLastGoodCfg(id) != wantGood {
				t.Errorf("БД=%d мастер=%d, ожидали %d; резерв совпал: %t", st.NodeMTU(id), s.masterOutboundMTU(id), wantMTU, st.NodeLastGoodCfg(id) == wantGood)
			}
			if trace, err := os.ReadFile(strings.TrimSuffix(path, ".json") + ".trace"); err != nil || string(trace) != "apply\ninspect\n" {
				t.Errorf("ожидалась только однократная сверка: %q, %v", trace, err)
			}
		})
	}
}

func TestMTUDNSRollbackIdentity(t *testing.T) {
	for _, edit := range []string{"other", "same-bytes", "none"} {
		t.Run(edit, func(t *testing.T) {
			const id = awgRegressionNode
			st := testStoreAPI(t)
			s, master := setupAWGTransportFixture(t, st)
			if _, err := st.DB().Exec(`UPDATE awg_cascades SET enabled=0; UPDATE nodes SET tunnel='ws-tls', mtu=1280`); err != nil {
				t.Fatal(err)
			}
			p := store.ExitDNSPolicy{Common: []string{"9.9.9.9"}}
			if err := st.SaveExitDNSPolicy(store.ExitDNSPolicy{}, p); err != nil {
				t.Fatal(err)
			}
			if err := st.ActivateExitDNS(id, p, p, nil); err != nil {
				t.Fatal(err)
			}
			n := s.getNode(id)
			tp := s.paramsFromCfg(n.Tunnel, n.Host, n.Port, n.TunnelCfg)
			tp.MTU = 1280
			old := s.buildNodeConfig(tp, p.Common...)
			st.SetNodeLastGoodCfg(id, old)
			path := os.Getenv("AWG_TEST_NODE")
			mtuTestWorker(t, path)
			if err := os.WriteFile(path, []byte(old), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(master)
			if err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("EDIT", edit)
			if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(`#!/bin/sh
set -eu
p=$AWG_TEST_NODE
if [ "$1" = restart ] && [ ! -f "$p.applied" ]; then
    cp "$p" "$p.applied"
    case "$EDIT" in
        other) printf '%s' '{"owner":"admin"}' > "$p" ;;
        same-bytes) cp "$p" "$p.new"; touch -r "$p" "$p.new"; mv "$p.new" "$p" ;;
    esac
    exit 1
fi
echo active
`), 0700); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.setNodeMTU(w, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(`{"id":"`+id+`","mtu":1340}`)))
			if w.Code != 202 {
				t.Fatal(w.Code)
			}
			failed, msg := pollApplyDone(t, id)
			tp.MTU = 1340
			applied, err := os.ReadFile(path + ".applied")
			if err != nil || string(applied) != s.buildNodeConfig(tp, p.Common...) {
				t.Fatal("не достигнут отказ мастера", msg)
			}
			want := map[string]string{"other": `{"owner":"admin"}`, "same-bytes": string(applied), "none": old}[edit]
			if got, e := os.ReadFile(path); e != nil || string(got) != want {
				t.Error("откат поверх чужого файла или потеря исходного")
			}
			if !failed || st.NodeMTU(id) != 1280 || st.NodeLastGoodCfg(id) != old {
				t.Error("неверный результат отката", msg)
			}
			if got, e := os.ReadFile(master); e != nil || string(got) != string(before) {
				t.Error("мастер не восстановлен")
			}
		})
	}
}

func TestMTUDNSPending(t *testing.T) {
	const id = "node-mtu"
	s, st, _ := setupMTUApplyTest(t, 1340)
	st.SetNodeMTU(id, 0)
	if _, err := st.DB().Exec(`INSERT INTO settings(key,value) VALUES ('exit_dns_decision_v1:node-mtu','incomplete')`); err != nil {
		t.Fatal(err)
	}
	global := func(body string) int {
		w := httptest.NewRecorder()
		s.setMTUDefault(w, httptest.NewRequest("POST", "/api/mtu/default", strings.NewReader(body)))
		return w.Code
	}
	if got := global(`{"node":1340,"client":1350}`); got != 409 || st.DefaultNodeMTU() != 1280 || st.DefaultClientMTU() != 1280 {
		t.Errorf("общий MTU при незавершённой сверке: %d", got)
	}
	if err := s.reapplyNodeTunnel(id); err == nil || !strings.Contains(err.Error(), "DNS") {
		t.Errorf("автосинхронизация не заблокирована: %v", err)
	}
	w := httptest.NewRecorder()
	s.setNodeMTU(w, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`)))
	if w.Code == 202 {
		pollApplyDone(t, id)
	}
	if w.Code != 409 || st.NodeMTU(id) != 1280 || st.NodeLastGoodCfg(id) != "" {
		t.Errorf("персональный MTU во время сверки: %d", w.Code)
	}
	if global(`{"client":1320}`) != 200 || st.DefaultClientMTU() != 1320 {
		t.Error("заблокирован клиентский MTU")
	}
	st.SetNodeMTU(id, 1310)
	if global(`{"node":1360}`) != 200 || st.DefaultNodeMTU() != 1360 || st.NodeMTU(id) != 1310 {
		t.Error("заблокирован общий MTU при независимом локальном значении")
	}
}
