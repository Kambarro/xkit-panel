package panelupdate

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
)

// Main 1.9.3–1.9.5 speaks protocol 1. Only the optional step timeline is absent.
const mainWorkerV1 = "d695c2ea5a5ff67435421b3ef26808f5ec161d451e405502b8324a19213fda61"

//go:embed update_worker.py
var recoveryWorker []byte

const RecoveryRoot = "/usr/local/lib/xkit-panel/recovery"

var currentBuild atomic.Value

func SetCurrentBuild(b BuildInfo) { b.Protocol = 1; currentBuild.Store(b) }
func CurrentBuild() BuildInfo {
	if b := currentBuild.Load(); b != nil {
		return b.(BuildInfo)
	}
	return BuildInfo{Channel: "main", Protocol: 1}
}

type RecoveryConfig struct {
	Root      string   `json:"root"`
	Bin       string   `json:"bin"`
	DB        string   `json:"db"`
	HealthURL string   `json:"health_url"`
	Service   string   `json:"service"`
	Result    string   `json:"result"`
	Files     []string `json:"files"`
}

func (c RecoveryConfig) Defaults() RecoveryConfig {
	if c.Root == "" {
		c.Root = RecoveryRoot
	}
	if c.Bin == "" {
		c.Bin = PanelBinPath
	}
	if c.DB == "" {
		c.DB = "/var/lib/xkit-panel/panel.db"
	}
	if c.Service == "" {
		c.Service = PanelServiceName
	}
	if c.HealthURL == "" {
		c.HealthURL = PanelHealthURL
	}
	if c.Result == "" {
		c.Result = filepath.Join(filepath.Dir(c.DB), "update-result.json")
	}
	if c.Files == nil {
		c.Files = []string{"/usr/local/bin/xray", "/usr/local/etc/xray/config.json", "/etc/nginx/conf.d/xkit-panel.conf", "/etc/systemd/system/xkit-panel.service", "/etc/systemd/system/xkit-panel.service.d/pass.conf"}
	}
	return c
}
func (c RecoveryConfig) Validate() error {
	for _, p := range append([]string{c.Root, c.Bin, c.DB, c.Result}, c.Files...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" || strings.ContainsAny(p, "\x00\n\r") {
			return fmt.Errorf("invalid recovery path")
		}
	}
	u, e := url.Parse(c.HealthURL)
	if e != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1") {
		return fmt.Errorf("recovery health must be loopback HTTP")
	}
	if c.Service == "" || strings.ContainsAny(c.Service, "/ \t\r\n;$") {
		return fmt.Errorf("invalid recovery service")
	}
	return nil
}
func AssetArch() (string, error) {
	switch runtime.GOARCH {
	case "amd64":
		return "linux-64", nil
	case "arm64":
		return "linux-arm64-v8a", nil
	}
	return "", fmt.Errorf("unsupported panel architecture")
}
func InspectBuild(path string) (BuildInfo, error) {
	var b BuildInfo
	arch, e := AssetArch()
	if e != nil {
		return b, e
	}
	if e = ValidateBinary(path, arch); e != nil {
		return b, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, path, "--build-info").Output()
	if e != nil {
		return b, fmt.Errorf("build-info protocol unavailable: %w", e)
	}
	if e = json.Unmarshal(out, &b); e != nil {
		return b, e
	}
	if b.Protocol != 1 || !ValidChannel(b.Channel) || !ValidTag(b.Version, b.Channel) {
		return b, fmt.Errorf("unsupported/invalid build metadata")
	}
	return b, nil
}
func AcquireJob(db string) (func(), error) {
	return acquireJob(db, false)
}

// AcquireFleetJob admits exactly one coordinator, then lets the independent
// master transaction co-hold the lock. All other jobs require exclusive access.
func AcquireFleetJob(db string) (func(), error) {
	return acquireJob(db, true)
}

func acquireJob(db string, fleet bool) (func(), error) {
	f, e := os.OpenFile(db+".restore.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	// Conversion is not atomic on Linux. If another writer won, fail before dispatch.
	if fleet {
		if e = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); e != nil {
			f.Close()
			return nil, e
		}
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// InstallRecovery installs material from this verified build, never a downloaded
// unsigned repair script. The executable is a separate trusted copy, not Bin.
func InstallRecovery(c RecoveryConfig, source, signers string) error {
	c = c.Defaults()
	if e := c.Validate(); e != nil {
		return e
	}
	b, e := InspectBuild(source)
	if e != nil {
		return e
	}
	if b.Channel != "main" {
		return fmt.Errorf("recovery helper must be installed from a main build")
	}
	release, e := AcquireJob(c.DB)
	if e != nil {
		return e
	}
	defer release()
	if e = os.MkdirAll(c.Root, 0700); e != nil {
		return e
	}
	files := map[string][]byte{"update_worker.py": recoveryWorker, "allowed_signers": []byte(signers)}
	cfg, e := json.Marshal(c)
	if e != nil {
		return e
	}
	files["config.json"] = cfg
	if e = util.CopyFileAtomic(source, filepath.Join(c.Root, "xkit-panel-tool"), 0755); e != nil {
		return e
	}
	seal := map[string]string{}
	for name, data := range files {
		if e = util.WriteFileAtomic(filepath.Join(c.Root, name), data, 0600); e != nil {
			return e
		}
	}
	wrapper := "#!/bin/sh\nset -eu\nROOT=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nexec python3 \"$ROOT/update_worker.py\" recover \"$@\"\n"
	if e = util.WriteFileAtomic(filepath.Join(c.Root, "xkit-panel-recovery.sh"), []byte(wrapper), 0755); e != nil {
		return e
	}
	for _, name := range []string{"xkit-panel-tool", "update_worker.py", "allowed_signers", "config.json", "xkit-panel-recovery.sh"} {
		seal[name], e = FileDigest(filepath.Join(c.Root, name))
		if e != nil {
			return e
		}
	}
	data, e := json.Marshal(seal)
	if e != nil {
		return e
	}
	return util.WriteFileAtomic(filepath.Join(c.Root, "installed.json"), data, 0600)
}
func RecoveryReady(c RecoveryConfig) error {
	c = c.Defaults()
	var seal map[string]string
	data, e := os.ReadFile(filepath.Join(c.Root, "installed.json"))
	if e != nil {
		return fmt.Errorf("install independent recovery helper first: %w", e)
	}
	if e = json.Unmarshal(data, &seal); e != nil {
		return e
	}
	for _, name := range []string{"xkit-panel-tool", "update_worker.py", "allowed_signers", "config.json", "xkit-panel-recovery.sh"} {
		got, e := FileDigest(filepath.Join(c.Root, name))
		if e != nil || got != seal[name] {
			return fmt.Errorf("recovery helper damaged: %s", name)
		}
	}
	// Only dev can reuse the audited predecessor. Main must refresh its own
	// recovery bundle. Never accept arbitrary workers just because they are sealed.
	if seal["update_worker.py"] != fmt.Sprintf("%x", sha256.Sum256(recoveryWorker)) {
		if CurrentBuild().Channel != "dev" || seal["update_worker.py"] != mainWorkerV1 {
			return fmt.Errorf("recovery worker differs from the running panel build")
		}
		tool, err := InspectBuild(filepath.Join(c.Root, "xkit-panel-tool"))
		if err != nil || tool.Channel != "main" || tool.Dirty {
			return fmt.Errorf("legacy recovery requires a clean main tool")
		}
	}
	var installed RecoveryConfig
	data, e = os.ReadFile(filepath.Join(c.Root, "config.json"))
	if e != nil {
		return e
	}
	if e = json.Unmarshal(data, &installed); e != nil {
		return e
	}
	if installed.DB != c.DB || installed.Bin != c.Bin || installed.HealthURL != c.HealthURL || installed.Result != c.Result || installed.Service != c.Service || installed.Root != c.Root {
		return fmt.Errorf("recovery helper configuration differs from effective panel paths")
	}
	return nil
}

// RunFileHelper is shared by the independent Python orchestrator and Go CLI.
// SQLite snapshots and file publication always use the project's canonical Go
// primitives instead of maintaining another Python implementation.
func RunFileHelper(operation string, in io.Reader, out io.Writer) error {
	var p struct {
		SnapshotSpec
		Source      string          `json:"source"`
		Destination string          `json:"destination"`
		Mode        uint32          `json:"mode"`
		RestoreData bool            `json:"restore_data"`
		Path        string          `json:"path"`
		Data        json.RawMessage `json:"data"`
	}
	if e := json.NewDecoder(in).Decode(&p); e != nil {
		return e
	}
	switch operation {
	case "snapshot":
		return CreateSnapshot(p.SnapshotSpec)
	case "verify":
		m, e := VerifySnapshot(p.Dir)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(m)
	case "restore":
		return RestoreSnapshot(p.Dir, p.BinPath, p.DBPath, p.RestoreData)
	case "copy":
		return util.CopyFileAtomic(p.Source, p.Destination, os.FileMode(p.Mode))
	case "write":
		return util.WriteFileAtomic(p.Path, p.Data, 0600)
	default:
		return fmt.Errorf("unknown recovery helper operation")
	}
}
