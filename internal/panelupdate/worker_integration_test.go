package panelupdate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var nativeOnce sync.Once
var nativeDir string
var nativeErr error
var nativeBins map[string]string

func TestMain(m *testing.M) {
	rc := m.Run()
	if nativeDir != "" {
		os.RemoveAll(nativeDir)
	}
	os.Exit(rc)
}
func nativeFixture(t *testing.T, which string) string {
	t.Helper()
	nativeOnce.Do(func() {
		nativeDir, nativeErr = os.MkdirTemp(".", ".native-recovery-fixtures-")
		if nativeErr == nil {
			nativeDir, nativeErr = filepath.Abs(nativeDir)
		}
		if nativeErr != nil {
			return
		}
		source := `package main
import("encoding/json";"fmt";"os";"github.com/kambarro/xkit-panel/internal/panelupdate";"github.com/kambarro/xkit-panel/internal/store")
func siteCheck() error {
 var c panelupdate.RecoveryConfig
 if err:=json.NewDecoder(os.Stdin).Decode(&c);err!=nil{return err}
 panelupdate.SetCurrentBuild(panelupdate.BuildInfo{Version:version,Channel:channel,Commit:commit})
 release,err:=panelupdate.AcquireJob(c.DB);if err!=nil{return err};defer release()
 st,err:=store.Open(c.DB);if err!=nil{return err};defer st.Close()
 return panelupdate.CheckSiteBaseline(c,st.DB())
}
var version,channel,commit string
func main(){var e error;switch os.Args[1]{case "--site-check":e=siteCheck();case "--build-info":e=json.NewEncoder(os.Stdout).Encode(panelupdate.BuildInfo{Version:version,Channel:channel,Commit:commit,Protocol:1});case "--recovery-file":e=panelupdate.RunFileHelper(os.Args[2],os.Stdin,os.Stdout);case "--check-db":e=panelupdate.CheckDatabase(os.Args[2]);default:e=fmt.Errorf("not a daemon")};if e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}`
		src := filepath.Join(nativeDir, "main.go")
		nativeErr = os.WriteFile(src, []byte(source), 0600)
		if nativeErr != nil {
			return
		}
		nativeBins = map[string]string{}
		for _, item := range []struct{ name, version, channel, commit string }{{"old", "1.0.0", "main", "aaaaaaaa"}, {"dev", "2.0.0-dev.1", "dev", "bbbbbbbb"}, {"dev2", "2.0.0-dev.2", "dev", "dddddddd"}, {"main", "1.1.0", "main", "cccccccc"}, {"site", "2.1.0", "main", "eeeeeeee"}} {
			p := filepath.Join(nativeDir, item.name)
			flags := fmt.Sprintf("-X main.version=%s -X main.channel=%s -X main.commit=%s", item.version, item.channel, item.commit)
			out, err := exec.Command("go", "build", "-ldflags", flags, "-o", p, src).CombinedOutput()
			if err != nil {
				nativeErr = fmt.Errorf("native fixture: %w: %s", err, out)
				return
			}
			nativeBins[item.name] = p
		}
	})
	if nativeErr != nil {
		t.Fatal(nativeErr)
	}
	return nativeBins[which]
}

type workerHarness struct {
	cfg                 RecoveryConfig
	spec                SnapshotSpec
	log, state, toolDir string
	t                   *testing.T
}

func newWorkerHarness(t *testing.T) *workerHarness {
	t.Helper()
	t.Setenv("H_DNS_STOP", "")
	spec, _ := snapshotFixture(t)
	old := nativeFixture(t, "old")
	if err := BackupBinary(old, spec.BinPath); err != nil {
		t.Fatal(err)
	}
	h := &workerHarness{spec: spec, log: filepath.Join(filepath.Dir(spec.DBPath), "calls"), state: filepath.Join(filepath.Dir(spec.DBPath), "service-state"), toolDir: filepath.Join(filepath.Dir(spec.DBPath), "tools"), t: t}
	if err := os.Mkdir(h.toolDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.state, []byte("active"), 0600); err != nil {
		t.Fatal(err)
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	fake := `import os,sys,pathlib,subprocess,json
args=[a for a in sys.argv[1:] if a!='--']
with open(os.environ['H_CALLS'],'a') as f:f.write(repr(args)+'\n')
op=args[0];state=pathlib.Path(os.environ['H_STATE'])
if op=='is-active':
 val=state.read_text();print(val);sys.exit(0 if val=='active' else 3)
if op=='stop':
 if state.read_text()=='active' and os.environ.get('H_DNS_STOP'):
  import sqlite3
  with sqlite3.connect(os.environ['H_DB']) as db:
   if os.environ['H_DNS_STOP']=='unverified':
    assert db.execute("UPDATE nodes SET health='unverified' WHERE id='route'").rowcount==1
   else:
    db.execute("INSERT INTO settings(key,value) VALUES('exit_dns_decision_v1:','pending')")
 state.write_text('inactive')
 if os.environ.get('H_FAIL_STOP')=='1' and not state.with_suffix('.stop-once').exists():
  state.with_suffix('.stop-once').touch();sys.exit(23)
 sys.exit(0)
if op in ('start','restart'):
 b=json.loads(subprocess.check_output([os.environ['H_BIN'],'--build-info'],text=True))
 if os.environ.get('H_FAIL_NEWSTART')=='1' and b['channel']=='dev':sys.exit(23)
 if os.environ.get('H_FAIL_VERSION')==b['version']:sys.exit(23)
 state.write_text('active');sys.exit(0)
if op in ('daemon-reload','reload'):sys.exit(0)
sys.exit(72)
`
	if err := os.WriteFile(filepath.Join(h.toolDir, "systemctl"), []byte("#!"+py+"\n"+fake), 0755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"PATH": h.toolDir + ":" + os.Getenv("PATH"), "H_CALLS": h.log, "H_STATE": h.state, "H_BIN": spec.BinPath} {
		t.Setenv(k, v)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(h.state)
		if err != nil || string(b) != "active" {
			http.Error(w, "inactive", 503)
			return
		}
		info, err := InspectBuild(spec.BinPath)
		if err != nil {
			http.Error(w, "bad binary", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"panel": "ok", "version": info.Version, "commit": info.Commit, "channel": info.Channel})
	}))
	t.Cleanup(server.Close)
	h.cfg = RecoveryConfig{Root: filepath.Join(filepath.Dir(spec.DBPath), "recovery"), Bin: spec.BinPath, DB: spec.DBPath, HealthURL: server.URL, Result: filepath.Join(filepath.Dir(spec.DBPath), "result.json"), Service: "synthetic-panel", Files: []string{}}
	if err := InstallRecovery(h.cfg, old, "fixture public key unused by offline jobs\n"); err != nil {
		t.Fatal(err)
	}
	return h
}
func (h *workerHarness) job(which string) JobPlan {
	t := h.t
	t.Helper()
	bin := nativeFixture(t, which)
	info, err := InspectBuild(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := FileDigest(bin)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	return JobPlan{ID: filepath.Base(d), Tag: info.Version, Channel: info.Channel, Candidate: bin, SHA256: sum, StatusPath: filepath.Join(d, "status.json"), Timeout: 2}
}
func (h *workerHarness) run(plan JobPlan) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		h.t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(plan.StatusPath), "plan.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		h.t.Fatal(err)
	}
	out, err := exec.Command("python3", filepath.Join(h.cfg.Root, "update_worker.py"), "apply", path).CombinedOutput()
	return string(out), err
}
func (h *workerHarness) noStop() {
	h.t.Helper()
	b, _ := os.ReadFile(h.log)
	if strings.Contains(string(b), "'stop'") {
		h.t.Fatalf("service stopped unexpectedly: %s", b)
	}
}
func (h *workerHarness) current() BuildInfo {
	h.t.Helper()
	b, err := InspectBuild(h.cfg.Bin)
	if err != nil {
		h.t.Fatal(err)
	}
	return b
}

func TestIndependentWorkerFailedNewStartRestoresOldBuildAndDB(t *testing.T) {
	h := newWorkerHarness(t)
	t.Setenv("H_FAIL_NEWSTART", "1")
	out, err := h.run(h.job("dev"))
	if err == nil {
		t.Fatalf("failed start accepted: %s", out)
	}
	if got := h.current(); got.Version != "1.0.0" {
		t.Fatalf("old build lost: %+v\n%s", got, out)
	}
	b, _ := os.ReadFile(h.state)
	if string(b) != "active" {
		t.Fatalf("old service not running: %s\n%s", b, out)
	}
	var r UpdateResult
	b, err = os.ReadFile(h.cfg.Result)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.Status != "rolled_back" {
		t.Fatalf("honest rollback not recorded: %s\n%s", b, out)
	}
}
func TestIndependentWorkerPartialStopFailureRestartsOld(t *testing.T) {
	h := newWorkerHarness(t)
	t.Setenv("H_FAIL_STOP", "1")
	out, err := h.run(h.job("dev"))
	if err == nil {
		t.Fatalf("partial stop failure accepted: %s", out)
	}
	b, _ := os.ReadFile(h.state)
	if string(b) != "active" {
		t.Fatalf("partially stopped previous service left offline: %s\n%s", b, out)
	}
	if h.current().Version != "1.0.0" {
		t.Fatal("binary changed after stop failure")
	}
}
func TestIndependentWorkerDevToDevPreservesSealedMainBaseline(t *testing.T) {
	h := newWorkerHarness(t)
	if out, err := h.run(h.job("dev")); err != nil {
		t.Fatalf("first dev: %v\n%s", err, out)
	}
	baseline := filepath.Join(filepath.Dir(h.cfg.DB), "stable-baseline")
	before, err := os.ReadFile(filepath.Join(baseline, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := h.run(h.job("dev2")); err != nil {
		t.Fatalf("second dev: %v\n%s", err, out)
	}
	after, err := os.ReadFile(filepath.Join(baseline, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("dev-to-dev overwrote main baseline")
	}
	if info := h.current(); info.Version != "2.0.0-dev.2" {
		t.Fatalf("wrong build: %+v", info)
	}
}
