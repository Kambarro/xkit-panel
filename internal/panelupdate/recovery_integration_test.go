package panelupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func (h *workerHarness) recover(args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(h.cfg.Root, "xkit-panel-recovery.sh"), args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
func TestIndependentRecoveryWorksWithoutPrimaryBinary(t *testing.T) {
	h := newWorkerHarness(t)
	baseline := h.spec
	baseline.Dir = filepath.Join(filepath.Dir(h.cfg.DB), "stable-baseline")
	baseline.Build = h.current()
	if err := CreateSnapshot(baseline); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.cfg.Bin); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.state, []byte("inactive"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := h.recover("--offline")
	if err != nil {
		t.Fatalf("independent recovery needs missing primary executable: %v\n%s", err, out)
	}
	if got := h.current(); got.Version != "1.0.0" {
		t.Fatalf("wrong restored build: %+v", got)
	}
	b, err := os.ReadFile(h.state)
	if err != nil || string(b) != "active" {
		t.Fatalf("recovered panel offline: %s %v", b, err)
	}
}

// Only loopback fixture endpoints are added in tests; production defaults remain
// the official GitHub repository and the embedded owner trust anchor.
func (h *workerHarness) overrideRecovery(values map[string]any) {
	h.t.Helper()
	p := filepath.Join(h.cfg.Root, "config.json")
	raw, e := os.ReadFile(p)
	if e != nil {
		h.t.Fatal(e)
	}
	var cfg map[string]any
	if e = json.Unmarshal(raw, &cfg); e != nil {
		h.t.Fatal(e)
	}
	for k, v := range values {
		cfg[k] = v
	}
	raw, e = json.Marshal(cfg)
	if e != nil {
		h.t.Fatal(e)
	}
	if e = os.WriteFile(p, raw, 0600); e != nil {
		h.t.Fatal(e)
	}
	sealPath := filepath.Join(h.cfg.Root, "installed.json")
	raw, e = os.ReadFile(sealPath)
	if e != nil {
		h.t.Fatal(e)
	}
	var seal map[string]string
	if e = json.Unmarshal(raw, &seal); e != nil {
		h.t.Fatal(e)
	}
	for _, name := range []string{"config.json", "allowed_signers"} {
		seal[name], e = FileDigest(filepath.Join(h.cfg.Root, name))
		if e != nil {
			h.t.Fatal(e)
		}
	}
	raw, e = json.Marshal(seal)
	if e != nil {
		h.t.Fatal(e)
	}
	if e = os.WriteFile(sealPath, raw, 0600); e != nil {
		h.t.Fatal(e)
	}
}
func TestRecoveryOnlineSignatureChecksumAndArchitectureGate(t *testing.T) {
	for _, scenario := range []string{"published-stable", "tampered-binary", "bad-signature", "wrong-architecture"} {
		t.Run(scenario, func(t *testing.T) {
			h := newWorkerHarness(t)
			binary, e := os.ReadFile(nativeFixture(t, "main"))
			if e != nil {
				t.Fatal(e)
			}
			if scenario == "wrong-architecture" {
				binary[18] ^= 0xff
			}
			sum := sha256.Sum256(binary)
			assetArch, e := AssetArch()
			if e != nil {
				t.Fatal(e)
			}
			asset := "xkit-panel-" + assetArch
			directory := t.TempDir()
			sums := filepath.Join(directory, "SHA256SUMS")
			key := filepath.Join(directory, "test-key")
			manifest := []byte(hex.EncodeToString(sum[:]) + "  " + asset + "\n")
			if e = os.WriteFile(sums, manifest, 0600); e != nil {
				t.Fatal(e)
			}
			if out, e := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); e != nil {
				t.Fatalf("fixture signing key: %v %s", e, out)
			}
			if e = os.Chmod(key, 0600); e != nil {
				t.Fatal(e)
			}
			if out, e := exec.Command("ssh-keygen", "-Y", "sign", "-n", "xkit-release", "-f", key, sums).CombinedOutput(); e != nil {
				t.Fatalf("fixture signature: %v %s", e, out)
			}
			public, e := os.ReadFile(key + ".pub")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(h.cfg.Root, "allowed_signers"), append([]byte("xkit-release "), public...), 0600); e != nil {
				t.Fatal(e)
			}
			signature, e := os.ReadFile(sums + ".sig")
			if e != nil {
				t.Fatal(e)
			}
			if scenario == "tampered-binary" {
				binary = append(binary, 0xff)
			}
			if scenario == "bad-signature" {
				signature = []byte("not a signature\n")
			}
			var requests []string
			var requestsMu sync.Mutex
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestsMu.Lock()
				requests = append(requests, r.URL.Path)
				requestsMu.Unlock()
				switch r.URL.Path {
				case "/releases/latest":
					json.NewEncoder(w).Encode(map[string]any{"tag_name": "v1.1.0", "prerelease": false, "draft": false})
				case "/download/v1.1.0/" + asset:
					w.Write(binary)
				case "/download/v1.1.0/SHA256SUMS":
					w.Write(manifest)
				case "/download/v1.1.0/SHA256SUMS.sig":
					w.Write(signature)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			h.overrideRecovery(map[string]any{"api_base": server.URL, "download_base": server.URL + "/download"})
			out, err := h.recover()
			if scenario == "published-stable" {
				if err != nil {
					t.Fatalf("signed stable recovery failed: %v\n%s", err, out)
				}
				if got := h.current(); got.Version != "1.1.0" || got.Channel != "main" {
					t.Fatalf("not latest stable: %+v", got)
				}
				if !strings.Contains(out, "published main 1.1.0") {
					t.Fatal(out)
				}
			} else {
				if err == nil {
					t.Fatalf("invalid release accepted: %s", out)
				}
				h.noStop()
				if h.current().Version != "1.0.0" {
					t.Fatal("primary changed before complete verification")
				}
			}
			requestsMu.Lock()
			defer requestsMu.Unlock()
			if len(requests) != 4 || requests[0] != "/releases/latest" {
				t.Fatal(fmt.Sprintf("unexpected release resolution: %v", requests))
			}
		})
	}
}
func TestRecoveryOfflineDataRollbackRequiresExplicitConfirmation(t *testing.T) {
	h := newWorkerHarness(t)
	h.cfg.Files = h.spec.ConfigFiles
	if err := InstallRecovery(h.cfg, nativeFixture(t, "old"), "fixture public key unused offline\n"); err != nil {
		t.Fatal(err)
	}
	if out, err := h.run(h.job("dev")); err != nil {
		t.Fatalf("prepare dev: %v %s", err, out)
	}
	st, err := store.Open(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SetSetting("snapshot-test", "post-dev-write"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	cfg := h.spec.ConfigFiles[0]
	if err = os.WriteFile(cfg, []byte("post-dev-config"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(h.log, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := h.recover("--offline", "--restore-data"); err == nil {
		t.Fatalf("unconfirmed data loss accepted: %s", out)
	}
	h.noStop()
	if h.current().Channel != "dev" {
		t.Fatal("unconfirmed recovery changed build")
	}
	if out, err := h.recover("--offline"); err != nil {
		t.Fatalf("binary-only recovery: %v %s", err, out)
	}
	st, err = store.Open(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.GetSetting("snapshot-test", ""); got != "post-dev-write" {
		t.Fatalf("silent DB reset: %q", got)
	}
	st.Close()
	if data, err := os.ReadFile(cfg); err != nil || string(data) != "post-dev-config" {
		t.Fatalf("silent config reset: %s %v", data, err)
	}
	if out, err := h.recover("--offline", "--restore-data", "--yes"); err != nil {
		t.Fatalf("confirmed data recovery: %v %s", err, out)
	}
	st, err = store.Open(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := st.GetSetting("snapshot-test", ""); got != "original" {
		t.Fatalf("pre-dev DB not restored: %q", got)
	}
	if data, err := os.ReadFile(cfg); err != nil || string(data) != "current-config" {
		t.Fatalf("pre-dev config not restored: %s %v", data, err)
	}
}
func TestIndependentWorkerRejectsBadSnapshotBeforeServiceStop(t *testing.T) {
	h := newWorkerHarness(t)
	if err := os.WriteFile(h.cfg.DB, []byte("corrupt sqlite database"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := FileDigest(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := h.run(h.job("dev")); err == nil {
		t.Fatalf("invalid DB snapshot accepted: %s", out)
	}
	h.noStop()
	if h.current().Version != "1.0.0" {
		t.Fatal("binary replaced before successful snapshot")
	}
	after, err := FileDigest(h.cfg.DB)
	if err != nil || after != before {
		t.Fatal("bad backup mutated original DB")
	}
	if _, err := VerifySnapshot(filepath.Join(filepath.Dir(h.cfg.DB), "stable-baseline")); err == nil {
		t.Fatal("incomplete dev baseline accepted")
	}
}
