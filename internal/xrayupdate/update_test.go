package xrayupdate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// The binaries, archive and digest in this harness are synthetic fixtures.
// Every external service/network command is replaced; no host unit is touched.
func fixtureBinary(t *testing.T, dir, version string) []byte {
	t.Helper()
	src := filepath.Join(dir, "main.go")
	code := `package main
import("crypto/sha256";"fmt";"os";"strings";"time")
var version string
func main(){
 if len(os.Args)==2 && os.Args[1]=="serve" { time.Sleep(time.Minute);return }
 if len(os.Args)>1&&os.Args[1]=="version"{
  if os.Getenv("XRAY_LIVE_FAULT")=="version" && version!="1.0.0" && strings.HasPrefix(os.Args[0],"/proc/") {version="1.0.0"}
  fmt.Println("Xray "+version);return
 }
 if len(os.Args)!=5 || os.Args[1]!="run" || os.Args[2]!="-test" || os.Args[3]!="-config" { os.Exit(3) }
 cfg,err:=os.ReadFile(os.Args[4]);if err!=nil{os.Exit(4)}
 log,err:=os.OpenFile(os.Getenv("XRAY_CALLS"),os.O_APPEND|os.O_WRONLY,0600);if err!=nil{os.Exit(5)}
 fmt.Fprintf(log,"tested %s %x\n",version,sha256.Sum256(cfg));log.Close()
 if os.Getenv("XRAY_RACE")=="preflight" {os.WriteFile(os.Getenv("XRAY_CONFIG"),[]byte("other"),0600)}
 if os.Getenv("XRAY_REJECT")=="latest" && os.Args[4]==os.Getenv("XRAY_CONFIG") {os.Exit(2)}
 if os.Getenv("XRAY_FAIL_CONFIG")=="1" || os.Getenv("XRAY_REJECT")==version{fmt.Fprintln(os.Stderr,"secret-from-xray");os.Exit(2)}
}`
	if err := os.WriteFile(src, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "fixture-"+version)
	cmd := exec.Command("go", "build", "-ldflags", "-X main.version="+version, "-o", bin, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fixture build: %v: %s", err, out)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type harness struct {
	opts                                            Options
	bin, config, log, state, tools, downloads, root string
	old, new                                        []byte
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessVersion(t, "2.0.0")
}
func newHarnessVersion(t *testing.T, version string) *harness {
	t.Helper()
	root := t.TempDir()
	h := &harness{root: root, bin: filepath.Join(root, "bin", "xray"), config: filepath.Join(root, "config.json"), log: filepath.Join(root, "calls"), state: filepath.Join(root, "state"), tools: filepath.Join(root, "tools"), downloads: filepath.Join(root, "downloads")}
	for _, p := range []string{filepath.Dir(h.bin), h.tools, h.downloads} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	h.old = fixtureBinary(t, root, "1.0.0")
	h.new = fixtureBinary(t, root, version)
	for p, data := range map[string][]byte{h.bin: h.old, h.config: []byte("{}\n"), h.state: []byte("active")} {
		if err := os.WriteFile(p, data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	fake := `import os,sys,pathlib,subprocess,shutil
name=pathlib.Path(sys.argv[0]).name
args=sys.argv[1:]
with open(os.environ['XRAY_CALLS'],'a') as f:f.write(name+' '+repr(args)+'\n')
if name=='systemd-run':
 if os.environ.get('XRAY_FAIL_LAUNCH')=='1':sys.exit(29)
 i=args.index('/bin/bash')
 if not os.environ.get('XRAY_LIVE'):os.execv('/bin/bash',args[i:])
 # Keep all real service processes children of this fake manager, not init.
 import socket
 server,client=socket.socketpair()
 os.environ['XRAY_CONTROL']=str(client.fileno())
 binary=os.environ['XRAY_BIN']
 def launch():return subprocess.Popen([binary,'serve'])
 def stop():
  if proc:proc.terminate();proc.wait()
 fault=os.environ.get('XRAY_LIVE_FAULT')
 proc=launch()
 if fault=='stale':
  copy=binary+'.copy';shutil.copy2(binary,copy);os.replace(copy,binary)
 starts=shows=0
 try:
  job=subprocess.Popen(args[i:],pass_fds=(client.fileno(),))
  client.close()
  while action:=server.recv(64):
   if action==b'stop':stop();proc=None
   if action==b'start':
    starts+=1;shows=0
    if fault=='wrong' and starts==1:
     proc=subprocess.Popen([str(pathlib.Path(binary).parent.parent/'fixture-1.0.0'),'serve'])
    else:proc=launch()
   if action==b'show':
    shows+=1
    # Type=simple can be active while the service child has not exec'ed yet.
    if fault=='exec-delay' and starts and shows==1:
     server.sendall(b'0');continue
    if fault=='edit' and starts==0 and shows==2:pathlib.Path(os.environ['XRAY_CONFIG']).write_text('other')
    if fault=='cycle'+str(starts) and shows==2:stop();proc=launch()
   server.sendall(str(proc.pid if proc else 0).encode())
  rc=job.wait()
  if proc and proc.poll() is None:
   exe=f'/proc/{proc.pid}/exe'
   if os.path.samefile(exe,binary):
    pathlib.Path(os.environ['XRAY_LIVE']).write_bytes(subprocess.check_output([exe,'version']))
  sys.exit(rc)
 finally:stop()
if name=='uname':
 print(os.environ['XRAY_MACHINE']);sys.exit(0)
if name=='curl':
 if os.environ.get('XRAY_FAIL_DOWNLOAD')=='1':sys.exit(22)
 dest=args[args.index('-o')+1];asset=args[-1].split('/')[-1]
 shutil.copyfile(pathlib.Path(os.environ['XRAY_DOWNLOADS'])/asset,dest)
 if os.environ.get('XRAY_FAIL_BACKUP')=='1':pathlib.Path(dest).with_name('previous').mkdir(exist_ok=True)
 sys.exit(0)
if name=='systemctl':
 args=[a for a in args if a not in ('--','--quiet')]
 op=args[0];state=pathlib.Path(os.environ['XRAY_STATE'])
 def control(action):
  fd=int(os.environ['XRAY_CONTROL']);os.write(fd,action.encode());return os.read(fd,64).decode()
 if op=='show' and 'XRAY_CONTROL' in os.environ:
  assert 'MainPID' in args and '--value' in args
  print(control(op));sys.exit(0)
 if op=='is-active':
  if os.environ.get('XRAY_FAIL_PROBE')=='1':sys.exit(1)
  val=state.read_text();print(val);sys.exit(0 if val=='active' else 3)
 config=pathlib.Path(os.environ['XRAY_CONFIG'])
 race=os.environ.get('XRAY_RACE')
 if op=='stop':
  if 'XRAY_CONTROL' in os.environ:control(op)
  if race=='stop' and state.read_text()=='active':config.write_text('other')
  state.write_text('inactive');sys.exit(0)
 if op=='start':
  version=subprocess.check_output([os.environ['XRAY_BIN'],'version'],text=True)
  if race=='recovery' and '1.0.0' in version:config.write_text('other')
  if race=='lost-backup' and '1.0.0' not in version:
   next(pathlib.Path(os.environ['XRAY_BIN']).parent.glob('.xkit-xray-update-*/previous')).unlink()
   sys.exit(23)
  if '1.0.0' not in version and race=='start':config.write_text('other')
  if '1.0.0' not in version and race=='same':
   copy=config.with_name('other');shutil.copy2(config,copy);copy.replace(config)
   os.link(config,copy);sys.exit(23)
  if os.environ.get('XRAY_FAIL_ALLSTART')=='1' or (os.environ.get('XRAY_FAIL_NEWSTART')=='1' and '1.0.0' not in version):sys.exit(23)
  if 'XRAY_CONTROL' in os.environ:control(op);print('starting')
  state.write_text('active');sys.exit(0)
 sys.exit(71)
sys.exit(72)
`
	for _, name := range []string{"systemd-run", "uname", "curl", "systemctl"} {
		if err := os.WriteFile(filepath.Join(h.tools, name), []byte("#!"+py+"\n"+fake), 0755); err != nil {
			t.Fatal(err)
		}
	}
	machine := "x86_64"
	if runtime.GOARCH == "arm64" {
		machine = "aarch64"
	}
	for k, v := range map[string]string{"PATH": h.tools + ":" + os.Getenv("PATH"), "XRAY_CALLS": h.log, "XRAY_STATE": h.state, "XRAY_BIN": h.bin, "XRAY_CONFIG": h.config, "XRAY_DOWNLOADS": h.downloads, "XRAY_MACHINE": machine} {
		t.Setenv(k, v)
	}
	h.opts = Options{BinPath: h.bin, ConfigPath: h.config, LockPath: filepath.Join(root, "job.lock"), ServiceName: "synthetic-xray"}
	h.archive(t, h.new, false)
	return h
}
func (h *harness) archive(t *testing.T, data []byte, badDigest bool) {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, e := z.Create("xray")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write(data); e != nil {
		t.Fatal(e)
	}
	if e = z.Close(); e != nil {
		t.Fatal(e)
	}
	arch := "64"
	if runtime.GOARCH == "arm64" {
		arch = "arm64-v8a"
	}
	name := "Xray-linux-" + arch + ".zip"
	sum := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	if badDigest {
		sum = strings.Repeat("0", 64)
	}
	if e = os.WriteFile(filepath.Join(h.downloads, name), buf.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(h.downloads, name+".dgst"), []byte("SHA256= "+sum+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
}
func (h *harness) run(t *testing.T) (string, error) {
	t.Helper()
	return h.runVersion(t, "2.0.0")
}
func (h *harness) runVersion(t *testing.T, version string) (string, error) {
	t.Helper()
	s, e := ScriptWithOptions(version, h.opts)
	if e != nil {
		t.Fatal(e)
	}
	out, e := exec.Command("/bin/bash", "-c", s).CombinedOutput()
	return string(out), e
}
func (h *harness) assertOld(t *testing.T) {
	t.Helper()
	data, e := os.ReadFile(h.bin)
	if e != nil || !bytes.Equal(data, h.old) {
		t.Fatalf("previous binary lost, read error=%v", e)
	}
}
func (h *harness) assertNoStop(t *testing.T) {
	t.Helper()
	data, _ := os.ReadFile(h.log)
	if strings.Contains(string(data), "'stop'") {
		t.Fatalf("service stopped before prerequisites passed: %s", data)
	}
}

func TestFailedStartRestoresPreviousBinary(t *testing.T) {
	h := newHarness(t)
	t.Setenv("XRAY_FAIL_NEWSTART", "1")
	out, e := h.run(t)
	if e == nil {
		t.Fatalf("start failure reported success: %s", out)
	}
	h.assertOld(t)
	state, _ := os.ReadFile(h.state)
	if string(state) != "active" {
		t.Fatalf("previous service not recovered: %s\n%s", state, out)
	}
}
func TestChecksumFailureDoesNotStopService(t *testing.T) {
	h := newHarness(t)
	h.archive(t, h.new, true)
	out, e := h.run(t)
	if e == nil {
		t.Fatalf("bad checksum accepted: %s", out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestInvalidConfigDoesNotStopService(t *testing.T) {
	h := newHarness(t)
	t.Setenv("XRAY_FAIL_CONFIG", "1")
	out, e := h.run(t)
	if e == nil {
		t.Fatalf("invalid config accepted: %s", out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestWorkerLaunchFailureDoesNotMutate(t *testing.T) {
	h := newHarness(t)
	t.Setenv("XRAY_FAIL_LAUNCH", "1")
	if out, e := h.run(t); e == nil {
		t.Fatalf("launch failure accepted: %s", out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestSuccessfulUpdateKeepsServiceAndConfig(t *testing.T) {
	h := newHarness(t)
	out, e := h.run(t)
	if e != nil {
		t.Fatalf("update failed: %v\n%s", e, out)
	}
	data, _ := os.ReadFile(h.bin)
	if !bytes.Equal(data, h.new) {
		t.Fatal("new binary missing")
	}
	data, _ = os.ReadFile(h.state)
	if string(data) != "active" {
		t.Fatal("service inactive")
	}
	data, _ = os.ReadFile(h.config)
	if string(data) != "{}\n" {
		t.Fatal("config changed")
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "2.0.0") {
		t.Fatalf("version not returned: %s", out)
	}
}
func TestInactiveServiceIsNotEnabled(t *testing.T) {
	h := newHarness(t)
	if e := os.WriteFile(h.state, []byte("inactive"), 0600); e != nil {
		t.Fatal(e)
	}
	out, e := h.run(t)
	if e != nil {
		t.Fatalf("update: %v\n%s", e, out)
	}
	data, _ := os.ReadFile(h.log)
	if strings.Contains(string(data), "'start'") {
		t.Fatalf("initially stopped service was started: %s", data)
	}
}
func TestRollbackFailureIsReportedAndBackupRetained(t *testing.T) {
	h := newHarness(t)
	t.Setenv("XRAY_FAIL_ALLSTART", "1")
	out, e := h.run(t)
	if e == nil || !strings.Contains(strings.ToLower(out), "rollback") {
		t.Fatalf("rollback failure hidden: %v\n%s", e, out)
	}
	h.assertOld(t)
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(h.bin), ".xkit-xray-update-*", "previous"))
	if len(matches) != 1 {
		t.Fatalf("backup not retained: %v\n%s", matches, out)
	}
}
func TestWrongArchitectureDoesNotStopService(t *testing.T) {
	h := newHarness(t)
	invalid := append([]byte(nil), h.new...)
	if runtime.GOARCH == "arm64" {
		invalid[18] = 62
	} else {
		invalid[18] = 183
	}
	invalid[19] = 0
	h.archive(t, invalid, false)
	out, err := h.run(t)
	if err == nil || !strings.Contains(out, "architecture") {
		t.Fatalf("wrong architecture not rejected: %v\n%s", err, out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestWrongCandidateVersionDoesNotStopService(t *testing.T) {
	h := newHarness(t)
	h.archive(t, h.old, false)
	out, err := h.run(t)
	if err == nil || !strings.Contains(out, "version") {
		t.Fatalf("wrong version not rejected: %v\n%s", err, out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestDownloadFailureDoesNotStopService(t *testing.T) {
	h := newHarness(t)
	t.Setenv("XRAY_FAIL_DOWNLOAD", "1")
	if out, err := h.run(t); err == nil {
		t.Fatalf("failed download accepted: %s", out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestProbeFailureDoesNotStopService(t *testing.T) {
	h := newHarness(t)
	t.Setenv("XRAY_FAIL_PROBE", "1")
	if out, err := h.run(t); err == nil {
		t.Fatalf("unknown service state accepted: %s", out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestBackupFailureDoesNotStopService(t *testing.T) {
	h := newHarness(t)
	t.Setenv("XRAY_FAIL_BACKUP", "1")
	if out, err := h.run(t); err == nil {
		t.Fatalf("failed backup accepted: %s", out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}
func TestUpdateHonorsHeldRestoreLock(t *testing.T) {
	h := newHarness(t)
	h.opts.LockPath = filepath.Join(h.root, "panel.db.restore.lock")
	f, err := os.OpenFile(h.opts.LockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	out, err := h.run(t)
	if err == nil || !strings.Contains(out, "lock") {
		t.Fatalf("existing restore/update owner ignored: %v\n%s", err, out)
	}
	h.assertOld(t)
	h.assertNoStop(t)
}

func TestVersionValidation(t *testing.T) {
	for _, v := range []string{"", "v2.0.0", "2.0.0;id", "2.0.0\n", "../../2.0.0"} {
		if _, e := Script(v); e == nil {
			t.Errorf("accepted malformed version %q", v)
		}
	}
}
