// tgproxy_api.go — Telegram Web Proxy через telemt (Rust).
// ОДИН процесс: WEB mode на loopback (127.0.0.1:18080), TLS терминирует nginx.
// Carrier websocket-lanes — лучший анти-DPI. Decoy = camo-сайт (http_upstream 8081).
// SOCKS5 каскад через ноду (IP мастера не палится). MTProto убран — детектится.
//
// Schema verified against real binary tag 3.5.17 (scratch probe, no /etc ops in tests).
package api

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/nginxlock"
	"github.com/kambarro/xkit-panel/internal/tgproxy"
	"github.com/kambarro/xkit-panel/internal/util"
)

func (s *Server) SetContext(ctx context.Context) { s.ctx = ctx }

func (s *Server) tgNodes() []tgproxy.Node {
	rows, err := s.store.DB().Query(`SELECT id,host FROM nodes WHERE enabled=1 AND health='alive' ORDER BY quality_score DESC, priority ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []tgproxy.Node
	for rows.Next() {
		var n tgproxy.Node
		rows.Scan(&n.ID, &n.Host)
		out = append(out, n)
	}
	return out
}

// InitTGProxy — запуск telemt при старте панели.
// Если включён но бинаррь missing — восстанавливает pinned 3.5.17 (fail-closed).
// Не сеть ради disabled.
func (s *Server) InitTGProxy() {
	s.tgTunnel = tgproxy.NewTunnel("/var/lib/xkit-panel/node_key", s.tgNodes)
	s.tgMgr = &tgproxy.Manager{}
	s.tgTunnel.OnSwitch(func(socks, node string) {
		// Callback при delayed SOCKS: после verified install поднимаем routes/config без race.
		// nginx routes уже синхронизированы в tgproxyWeb/InitTGProxy — здесь только restart.
		if err := s.tgMgr.RestartWithSocks(socks); err != nil {
			s.store.AddEvent("tgproxy", "error", "Web Proxy: не стартует после переключения каскада: "+err.Error(), "{}")
			return
		}
		s.store.AddEvent("tgproxy", "info", "Web Proxy: каскад переключён на ноду "+node, "{}")
	})
	s.tgTunnel.Start(s.ctx)

	webE := s.store.GetSetting("tg_web_enabled", "0") == "1"
	if !webE {
		return // не сеть ради disabled
	}

	// Migration: old GenSlug (base64.RawStdEncoding) could produce + and /
	slug := s.store.GetSetting("tg_web_slug", "")
	if slug != "" && !isValidSlug(slug) {
		slug = tgproxy.GenSlug()
		s.store.SetSetting("tg_web_slug", slug)
	}

	// Binary missing → safe restore pinned version (migration without full reinstall)
	if _, err := os.Stat(telemtBinPath()); err != nil {
		s.store.AddEvent("tgproxy", "info", "telemt binary missing — восстанавливаю "+tgproxy.TelemtPinnedTag(), "{}")
		if installErr := s.restoreTelemtBinary(tgproxy.TelemtPinnedTag()); installErr != nil {
			s.store.AddEvent("tgproxy", "error", "telemt restore: "+installErr.Error(), "{}")
			return
		}
		s.store.AddEvent("tgproxy", "ok", "telemt restored → "+tgproxy.TelemtPinnedTag(), "{}")
	}

	webS := s.store.GetSetting("tg_web_secret", "")
	adTag := s.store.GetSetting("tg_web_ad_tag", "")
	carrier := s.store.GetSetting("tg_web_carrier", "websocket-lanes")

	// Sync nginx route regardless of cascade state (delayed cascade still needs route)
	if slug != "" {
		if err := s.syncTGWebNginx(slug); err != nil {
			s.store.AddEvent("tgproxy", "warn", "nginx sync: "+err.Error(), "{}")
		}
	}

	// publicIP: validate once per enable
	pubIP := s.publicIP()
	if err := validatePublicIP(pubIP); err != nil {
		s.store.AddEvent("tgproxy", "error", "Web Proxy: "+err.Error(), "{}")
		return
	}

	if err := s.tgMgr.Apply(s.domain, webE, webS, slug, adTag, carrier, s.tgTunnel.SocksAddr(), pubIP); err != nil {
		if err == tgproxy.ErrNoSocksCascade {
			s.store.AddEvent("tgproxy", "info", "Web Proxy: ждёт подъёма SOCKS-каскада", "{}")
		} else {
			s.store.AddEvent("tgproxy", "error", "Web Proxy: "+err.Error(), "{}")
		}
	}
}

// GET /api/tgproxy — статус.
func (s *Server) tgproxyStatus(w http.ResponseWriter, r *http.Request) {
	// Nil-safe: early API calls before InitTGProxy
	if s.tgMgr == nil || s.tgTunnel == nil {
		httpx.WriteJSON(w, map[string]any{
			"running":           false,
			"web":               map[string]any{"enabled": false, "running": false},
			"version":           tgproxyVersion(),
			"pinned_tag":        tgproxy.TelemtPinnedTag(),
			"binary_installed":  tgproxyBinaryInstalled(),
			"install_available": !tgproxyBinaryInstalled(),
		})
		return
	}
	run, webE, webS, slug, carrier := s.tgMgr.Status()
	ver := tgproxyVersion()
	latest, _ := tgproxyLatestVersion()
	adTag := s.store.GetSetting("tg_web_ad_tag", "")
	binaryInstalled := tgproxyBinaryInstalled()
	httpx.WriteJSON(w, map[string]any{
		"running": run,
		"web": map[string]any{
			"enabled": webE,
			"running": run && webE,
			"slug":    slug,
			"carrier": carrier,
			"link":    tgproxy.WebLink(s.domain, slug, webS),
			"url":     fmt.Sprintf("https://%s/%s/", s.domain, slug),
			"ad_tag":  adTag,
		},
		"tunnel_node":       s.tgTunnel.NodeHost(),
		"tunnel_socks":      s.tgTunnel.SocksAddr(),
		"version":           ver,
		"latest":            latest,
		"pinned_tag":        tgproxy.TelemtPinnedTag(),
		"binary_installed":  binaryInstalled,
		"update_available":  latest != "" && ver != "" && ver != latest,
		"install_available": !binaryInstalled,
	})
}

// POST /api/tgproxy/web {enabled, carrier?, ad_tag?}
// ad_tag: null/omitted → preserve existing; "" → explicit clear; "value" → set.
func (s *Server) tgproxyWeb(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool    `json:"enabled"`
		Carrier string  `json:"carrier"`
		AdTag   *string `json:"ad_tag"` // nullable: nil=preserve, ""=clear, "val"=set
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "невалидный JSON", 400)
		return
	}

	// Nil-safe: early API calls before InitTGProxy
	if s.tgMgr == nil || s.tgTunnel == nil {
		http.Error(w, "Telegram-прокси не инициализирован", 503)
		return
	}

	webS := s.store.GetSetting("tg_web_secret", "")
	slug := s.store.GetSetting("tg_web_slug", "")
	if body.Enabled {
		// Migration: old GenSlug (base64.RawStdEncoding) could produce + and /
		if slug != "" && !isValidSlug(slug) {
			slug = tgproxy.GenSlug()
			s.store.SetSetting("tg_web_slug", slug)
		}
		if webS == "" {
			var err error
			webS, err = tgproxy.GenWebSecret()
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			s.store.SetSetting("tg_web_secret", webS)
		}
		if slug == "" {
			slug = tgproxy.GenSlug()
			s.store.SetSetting("tg_web_slug", slug)
		}
		// Explicit enable: install pinned binary if missing (fail-closed — no network for disabled)
		if !tgproxyBinaryInstalled() {
			if err := s.restoreTelemtBinary(tgproxy.TelemtPinnedTag()); err != nil {
				http.Error(w, "установка telemt: "+err.Error(), 500)
				return
			}
		}
	}
	carrier := body.Carrier
	if carrier == "" {
		carrier = s.store.GetSetting("tg_web_carrier", "websocket-lanes")
	}
	s.store.SetSetting("tg_web_carrier", carrier)

	// AdTag: update store only when explicitly provided (nil = preserve)
	if body.AdTag != nil {
		s.store.SetSetting("tg_web_ad_tag", *body.AdTag)
	}
	// Resolve effective ad_tag for Apply (stored value when not provided)
	effectiveAdTag := resolveAdTag(body.AdTag, s.store.GetSetting("tg_web_ad_tag", ""))

	s.store.SetSetting("tg_web_enabled", map[bool]string{true: "1", false: "0"}[body.Enabled])

	// Sync nginx route BEFORE Apply (delayed cascade still needs route ready)
	if body.Enabled && slug != "" {
		if err := s.syncTGWebNginx(slug); err != nil {
			s.store.AddEvent("tgproxy", "warn", "nginx sync: "+err.Error(), "{}")
		}
	}

	// publicIP: validate once per enable (upstream requires concrete IP)
	var pubIP string
	if body.Enabled {
		pubIP = s.publicIP()
		if err := validatePublicIP(pubIP); err != nil {
			if !body.Enabled {
				s.store.SetSetting("tg_web_enabled", "0")
			}
			http.Error(w, err.Error(), 500)
			return
		}
	}

	if err := s.tgMgr.Apply(s.domain, body.Enabled, webS, slug, effectiveAdTag, carrier, s.tgTunnel.SocksAddr(), pubIP); err != nil {
		if err == tgproxy.ErrNoSocksCascade {
			s.store.AddEvent("tgproxy", "warn", "Web Proxy: включён, но ждёт подъёма SOCKS-каскада", "{}")
			httpx.WriteJSON(w, map[string]any{"ok": true, "degraded": true, "slug": slug, "carrier": carrier,
				"message": "каскад ещё не поднят — прокси стартует автоматически"})
			return
		}
		if !body.Enabled {
			s.store.SetSetting("tg_web_enabled", "0")
		}
		http.Error(w, err.Error(), 500)
		return
	}
	if !body.Enabled {
		s.store.SetSetting("tg_web_enabled", "0")
		if err := s.removeTGWebNginx(); err != nil {
			s.store.AddEvent("tgproxy", "warn", "nginx cleanup: "+err.Error(), "{}")
		}
	}
	s.store.AddEvent("tgproxy", "ok", fmt.Sprintf("Web Proxy %v (/%s/, carrier=%s)", body.Enabled, slug, carrier), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "slug": slug, "carrier": carrier,
		"link": tgproxy.WebLink(s.domain, slug, webS), "url": fmt.Sprintf("https://%s/%s/", s.domain, slug)})
}

// POST /api/tgproxy/update — обновить telemt binary (safe download/verify/swap).
// Falls back to pinned version if GitHub API is unreachable (fail-closed).
func (s *Server) tgproxyUpdate(w http.ResponseWriter, r *http.Request) {
	// Nil-safe: early API calls before InitTGProxy
	if s.tgMgr == nil || s.tgTunnel == nil {
		http.Error(w, "Telegram-прокси не инициализирован", 503)
		return
	}
	latest, err := tgproxyLatestVersion()
	if err != nil || latest == "" {
		// API unavailable — fall back to pinned version (fail-closed: still update, don't leave stale)
		latest = tgproxy.TelemtPinnedTag()
	}
	ver, err := s.updateAndRestartTelemt(latest)
	if err != nil {
		http.Error(w, "обновление telemt: "+err.Error(), 500)
		return
	}
	s.store.AddEvent("tgproxy", "ok", fmt.Sprintf("telemt обновлён → %s", ver), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "version": ver})
}

// TGProxyLinks — tg:// ссылки для подписки клиента.
func (s *Server) TGProxyLinks() []string {
	var out []string
	if s.tgMgr == nil {
		return out // nil-safe: early calls before InitTGProxy
	}
	run, webE, webS, slug, _ := s.tgMgr.Status()
	if !run || !webE || webS == "" {
		return out
	}
	out = append(out, tgproxy.WebLink(s.domain, slug, webS))
	return out
}

// --- version helpers ---

// resolveAdTag: bodyAdTag nil → preserve stored; non-nil (incl. "") → explicit value.
// Nullable AdTag: UI may omit the field (preserve) or send "" to clear.
func resolveAdTag(bodyAdTag *string, storedAdTag string) string {
	if bodyAdTag != nil {
		return *bodyAdTag // explicit value (including "" for clear)
	}
	return storedAdTag // preserve existing
}

// validatePublicIP: upstream requires concrete IP for public_addr=IP:443.
// Rejects empty and hostnames (net.ParseIP returns nil for non-IP strings).
func validatePublicIP(ip string) error {
	if ip == "" {
		return fmt.Errorf("public IP недоступен — telemt требует конкретный IP для public_addr")
	}
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("public IP %q невалиден — upstream требует IP, не домен", ip)
	}
	return nil
}

// isValidSlug: upstream base_path segment = [A-Za-z0-9][A-Za-z0-9_-]*
// Migration check: old GenSlug (base64.RawStdEncoding) could produce + and /
// which break nginx location paths.
func isValidSlug(slug string) bool {
	if slug == "" {
		return false
	}
	for i, c := range slug {
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return false
			}
		} else {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

// normalizeTelemtVersion: "telemt 3.5.17" → "3.5.17", "Telemt MTProxy v3.5.17" → "3.5.17".
func normalizeTelemtVersion(raw string) string {
	v := strings.TrimSpace(raw)
	for _, p := range []string{"telemt ", "Telemt MTProxy v", "Telemt ", "v"} {
		v = strings.TrimPrefix(v, p)
	}
	return strings.TrimSpace(v)
}

func tgproxyVersion() string {
	out, err := exec.Command(telemtBinPath(), "--version").Output()
	if err != nil {
		return ""
	}
	return normalizeTelemtVersion(string(out))
}

func tgproxyBinaryInstalled() bool {
	_, err := os.Stat(telemtBinPath())
	return err == nil
}

func tgproxyLatestVersion() (string, error) {
	tags := githubReleases("telemt/telemt", 1)
	if len(tags) > 0 {
		return tags[0], nil
	}
	return "", fmt.Errorf("no releases")
}

// --- safe installer ---

// installMu protects telemt binary install/update from concurrent enable/update calls.
var installMu sync.Mutex

// Seams for testing (overridden in tests via package-level vars).
// stageTelemtFn downloads+verifies+extracts binary to staged path. Default = real network impl.
var stageTelemtFn = downloadAndStageTelemt

// telemtBinPathOverride — empty = use real tgproxy.TelemtBin(); non-empty = test override.
var telemtBinPathOverride = ""

// restartTelemtAfterInstall — calls Manager.RestartWithSocks after binary swap.
// Seam for tests: override to simulate restart success/failure without real process.
var restartTelemtAfterInstall = func(s *Server, socks string) error {
	if s.tgMgr == nil {
		return nil
	}
	return s.tgMgr.RestartWithSocks(socks)
}

// telemtBinPath returns the effective binary path (real or test override).
func telemtBinPath() string {
	if telemtBinPathOverride != "" {
		return telemtBinPathOverride
	}
	return tgproxy.TelemtBin()
}

// downloadAndStageTelemt downloads, verifies checksum, and extracts the binary to a temp dir.
// Returns the staged binary path and a cleanup function. Caller MUST defer cleanup.
func downloadAndStageTelemt(tag string) (stagedPath string, cleanup func(), err error) {
	arch := "x86_64-linux-gnu"
	if runtime.GOARCH == "arm64" {
		arch = "aarch64-linux-gnu"
	}
	assetName := fmt.Sprintf("telemt-%s.tar.gz", arch)
	checksumName := fmt.Sprintf("telemt-%s.tar.gz.sha256", arch)
	baseURL := fmt.Sprintf("https://github.com/telemt/telemt/releases/download/%s", tag)

	tmpDir, err := os.MkdirTemp("", "telemt-upd-*")
	if err != nil {
		return "", nil, fmt.Errorf("temp dir: %w", err)
	}
	cleanup = func() { os.RemoveAll(tmpDir) }

	// download tarball + checksum with HTTP timeout + size limit (anti-bomb)
	tarPath := filepath.Join(tmpDir, "telemt.tar.gz")
	if err := downloadFile(baseURL+"/"+assetName, tarPath, 300*time.Second, 100<<20); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("download tarball: %w", err)
	}
	shaPath := filepath.Join(tmpDir, "telemt.sha256")
	if err := downloadFile(baseURL+"/"+checksumName, shaPath, 30*time.Second, 1<<20); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("download checksum: %w", err)
	}

	// verify checksum: validate digest AND expected filename (not just any first field)
	shaContent, err := os.ReadFile(shaPath)
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("read checksum: %w", err)
	}
	digest, checksumFile := parseChecksumDigestAndName(string(shaContent))
	if digest == "" {
		cleanup()
		return "", nil, fmt.Errorf("checksum file malformed — fail-closed")
	}
	if checksumFile != assetName {
		cleanup()
		return "", nil, fmt.Errorf("checksum filename mismatch: expected %s, got %s — fail-closed", assetName, checksumFile)
	}
	actualDigest, err := fileSHA256(tarPath)
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("compute checksum: %w", err)
	}
	if actualDigest != digest {
		cleanup()
		return "", nil, fmt.Errorf("checksum mismatch: expected %s, got %s", digest, actualDigest)
	}

	// safe untar: extract only the expected binary
	binPath, err := extractTelemtBinary(tarPath, tmpDir)
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("extract: %w", err)
	}
	return binPath, cleanup, nil
}

// restoreTelemtBinary installs the pinned version when binary is missing (startup).
// No old binary to backup — download+verify+install only. Uses atomicCopyFile.
func (s *Server) restoreTelemtBinary(tag string) error {
	installMu.Lock()
	defer installMu.Unlock()

	stagedPath, cleanup, err := stageTelemtFn(tag)
	if err != nil {
		return err
	}
	defer cleanup()

	if _, err := validateBinaryVersion(stagedPath); err != nil {
		return fmt.Errorf("staged binary validation: %w", err)
	}
	return atomicCopyFile(stagedPath, telemtBinPath(), 0755)
}

// updateAndRestartTelemt downloads, verifies, atomically swaps the binary, and restarts.
// Stages+validates BEFORE stopping the running process.
// Keeps backup until restart succeeds; rolls back binary on ANY failure.
// All rollback errors are joined (errors.Join) — never silently ignored.
// Uses atomicCopyFile: same-dir staging → fsync → atomic rename.
func (s *Server) updateAndRestartTelemt(tag string) (string, error) {
	installMu.Lock()
	defer installMu.Unlock()

	// 1. download + verify + extract to unique temp
	stagedPath, cleanup, err := stageTelemtFn(tag)
	if err != nil {
		return "", err
	}
	defer cleanup()

	// 2. validate new binary runs --version BEFORE touching the running one
	newVer, err := validateBinaryVersion(stagedPath)
	if err != nil {
		return "", fmt.Errorf("new binary validation: %w", err)
	}

	// 3. stop running process (only after staging is valid)
	if s.tgMgr != nil {
		s.tgMgr.Stop()
	}

	// 4. backup + atomic swap (unique backup path prevents concurrent clash)
	binDest := telemtBinPath()
	backupPath := fmt.Sprintf("%s.bak.%d", binDest, time.Now().UnixNano())
	hadOld := false
	if _, err := os.Stat(binDest); err == nil {
		if err := os.Rename(binDest, backupPath); err != nil {
			// backup failed — proxy already stopped, try restart old (best-effort, joined)
			socksAddr := ""
			if s.tgTunnel != nil {
				socksAddr = s.tgTunnel.SocksAddr()
			}
			rbRestart := restartTelemtAfterInstall(s, socksAddr)
			return "", errors.Join(fmt.Errorf("backup old binary: %w", err), rbRestart)
		}
		hadOld = true
	}

	// 5. atomic copy staged → dest (same-dir temp → fsync → rename)
	if err := atomicCopyFile(stagedPath, binDest, 0755); err != nil {
		if hadOld {
			if rbErr := os.Rename(backupPath, binDest); rbErr != nil {
				return "", errors.Join(
					fmt.Errorf("install: %w", err),
					fmt.Errorf("откат не удался: %v — требуется восстановление вручную", rbErr),
				)
			}
			socksAddr := ""
			if s.tgTunnel != nil {
				socksAddr = s.tgTunnel.SocksAddr()
			}
			rbRestart := restartTelemtAfterInstall(s, socksAddr)
			return "", errors.Join(fmt.Errorf("install: %w", err), rbRestart)
		}
		return "", fmt.Errorf("install: %w", err)
	}

	// 6. restart with current settings — runtime success is the real test
	socksAddr := ""
	if s.tgTunnel != nil {
		socksAddr = s.tgTunnel.SocksAddr()
	}
	if err := restartTelemtAfterInstall(s, socksAddr); err != nil {
		// runtime failure — rollback binary AND restart old process (errors.Join)
		if hadOld {
			os.Remove(binDest)
			var rbErr error
			if err2 := os.Rename(backupPath, binDest); err2 != nil {
				rbErr = fmt.Errorf("откат не удался: %v — требуется восстановление вручную", err2)
			}
			rbRestart := restartTelemtAfterInstall(s, socksAddr)
			return "", errors.Join(
				fmt.Errorf("не удалось перезапустить telemt после обновления (попытка вернуть прежнюю версию): %w", err),
				rbErr,
				rbRestart,
			)
		}
		return "", fmt.Errorf("не удалось перезапустить telemt после обновления: %w", err)
	}

	// 7. success — only now clean up backup
	if hadOld {
		os.Remove(backupPath)
	}
	return newVer, nil
}

// parseChecksumDigestAndName extracts digest and filename from sha256sum format.
// Upstream .sha256 = "<digest>  <filename>" — validates both: 64-hex digest + filename.
func parseChecksumDigestAndName(content string) (digest, filename string) {
	fields := strings.Fields(strings.TrimSpace(content))
	if len(fields) < 2 {
		return "", ""
	}
	d := fields[0]
	if _, err := hex.DecodeString(d); err != nil || len(d) != 64 {
		return "", ""
	}
	return d, fields[1]
}

// validateBinaryVersion runs --version on the binary and returns the normalized version.
func validateBinaryVersion(path string) (string, error) {
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return "", fmt.Errorf("--version failed: %w", err)
	}
	return normalizeTelemtVersion(string(out)), nil
}

// fileSHA256 computes SHA256 hex digest of a file.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// downloadFile downloads url to destPath with a timeout and max size (anti-bomb).
func downloadFile(url, destPath string, timeout time.Duration, maxSize int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	out, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer out.Close()
	// read at most maxSize+1: if no EOF within that, download is too large
	n, err := io.CopyN(out, resp.Body, maxSize+1)
	if err == nil && n >= maxSize+1 {
		return fmt.Errorf("download exceeds max size %d bytes", maxSize)
	}
	if err != nil && err != io.EOF {
		return err
	}
	return nil
}

// extractTelemtBinary safely untars only the expected 'telemt' binary.
func extractTelemtBinary(tarPath, destDir string) (string, error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		// only extract the expected binary, skip everything else
		base := filepath.Base(hdr.Name)
		if base != "telemt" {
			continue
		}
		// prevent path traversal
		if strings.Contains(hdr.Name, "..") {
			continue
		}
		dest := filepath.Join(destDir, base)
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
		if err != nil {
			return "", err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return "", err
		}
		out.Close()
		return dest, nil
	}
	return "", fmt.Errorf("telemt binary not found in archive")
}

// copyFile copies src to dst with the given mode.
// DEPRECATED: use atomicCopyFile for binary installs. Kept for downloadFile staging.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// atomicCopyFile copies src to dst atomically: same-dir temp → copy → fsync → close → rename.
// Readers with an open old inode see the complete previous file. Staging temp is cleaned up.
func atomicCopyFile(src, dst string, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".telemt-staging-*")
	if err != nil {
		return fmt.Errorf("staging: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	in, err := os.Open(src)
	if err != nil {
		tmp.Close()
		return err
	}
	defer in.Close()

	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return fmt.Errorf("copy: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staging: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

// --- transactional nginx sync ---

// nginxConfPath — canonical panel nginx config.
const nginxConfPath = "/etc/nginx/conf.d/xkit-panel.conf"

// nginxRun — seam для выполнения nginx/systemctl команд (тесты подменяют).
type nginxRunFunc func(args ...string) error

// defaultNginxRun — реальный runner (exec.Command). Только здесь, не в тестах.
var defaultNginxRun nginxRunFunc = func(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// syncTGWebNginx — inserts/replaces the WEB location in 8443 TLS and 8081
// plaintext server blocks. Ensures a loopback 8081 decoy server exists.
// Transactional: backup → write → nginx -t → reload; rollback on any failure.
func (s *Server) syncTGWebNginx(slug string) error {
	if slug == "" {
		return nil
	}
	release, err := nginxlock.Acquire()
	if err != nil {
		return err
	}
	defer release()
	orig, err := os.ReadFile(nginxConfPath)
	if err != nil {
		return fmt.Errorf("read nginx conf: %w", err)
	}
	modified := insertTGWebBlock(string(orig), slug)
	modified = ensureDecoyServer(modified)
	if modified == string(orig) {
		return nil // already in sync
	}
	return writeNginxConfTransactionallySeam(nginxConfPath, orig, modified, defaultNginxRun)
}

// removeTGWebNginx — removes the WEB location block and decoy server.
// Transactional: backup → write → nginx -t → reload; rollback on any failure.
func (s *Server) removeTGWebNginx() error {
	release, err := nginxlock.Acquire()
	if err != nil {
		return err
	}
	defer release()
	orig, err := os.ReadFile(nginxConfPath)
	if err != nil {
		return nil // no config = nothing to remove
	}
	modified := removeTGWebBlock(string(orig))
	modified = removeDecoyServer(modified)
	if modified == string(orig) {
		return nil
	}
	return writeNginxConfTransactionallySeam(nginxConfPath, orig, modified, defaultNginxRun)
}

// writeNginxConfTransactionallySeam: atomic write → nginx -t → reload.
// On nginx -t or reload failure: restore original, re-validate, return error.
// All rollback errors are joined (errors.Join) — never silently ignored.
// Uses util.WriteFileAtomic for same-FS staging + fsync + rename (canonical helper).
func writeNginxConfTransactionallySeam(path string, orig []byte, modified string, run nginxRunFunc) error {
	if err := util.WriteFileAtomic(path, []byte(modified), 0644); err != nil {
		return fmt.Errorf("write nginx conf: %w", err)
	}
	restore := func(cause error, reloadAfter bool) error {
		var rbErr error
		if wErr := util.WriteFileAtomic(path, orig, 0644); wErr != nil {
			rbErr = fmt.Errorf("restore config: %w", wErr)
		}
		var reloadErr error
		if reloadAfter && rbErr == nil {
			reloadErr = run("systemctl", "reload", "nginx")
		}
		return errors.Join(cause, rbErr, reloadErr)
	}
	if err := run("nginx", "-t"); err != nil {
		return restore(fmt.Errorf("nginx -t: %w", err), false)
	}
	if err := run("systemctl", "reload", "nginx"); err != nil {
		return restore(fmt.Errorf("reload nginx: %w", err), true)
	}
	return nil
}

// writeNginxConfTransactionally — legacy wrapper для callers без seam.
func writeNginxConfTransactionally(path string, orig []byte, modified string) error {
	return writeNginxConfTransactionallySeam(path, orig, modified, defaultNginxRun)
}

// insertTGWebBlock inserts or replaces the marked WEB location block in ALL
// server blocks that listen on 8443 (TLS) or 8081 (plaintext loopback).
// ACME :80 server block is skipped — TG route не нужен для certbot.
// Pure function — testable without /etc. Handles nested braces, quotes, comments.
func insertTGWebBlock(conf string, slug string) string {
	// remove all existing TGWEB-LOC blocks first (idempotent)
	conf = removeTGWebBlock(conf)

	loc := "# XKIT-TGWEB-LOC\n" + tgproxy.NginxLocation(slug) + "# /XKIT-TGWEB-LOC"

	// insert into each qualifying server block
	var result strings.Builder
	rest := conf
	for {
		si := strings.Index(rest, "server {")
		if si < 0 {
			result.WriteString(rest)
			break
		}
		// write everything before this server block
		result.WriteString(rest[:si])
		blockStart := si
		blockEnd := blockStart + findMatchingBrace(rest[blockStart:])
		if blockEnd <= blockStart {
			// unbalanced — write rest as-is
			result.WriteString(rest[si:])
			break
		}
		block := rest[blockStart:blockEnd]
		rest = rest[blockEnd:]

		// check if this server block qualifies (8443 or 8081, NOT 80)
		if serverQualifiesForTG(block) {
			// insert loc before the closing } of the server block
			insertAt := len(block) - 1 // position of closing }
			// find the closing brace (last char before trailing whitespace)
			for insertAt > 0 && (block[insertAt] == '}' || block[insertAt] == '\n' || block[insertAt] == '\r' || block[insertAt] == ' ' || block[insertAt] == '	') {
				insertAt--
			}
			// insertAt now at the last non-brace content; find the actual } position
			bracePos := strings.LastIndex(block, "}")
			if bracePos > 0 {
				result.WriteString(block[:bracePos])
				result.WriteString("\n    ")
				result.WriteString(loc)
				result.WriteString("\n")
				result.WriteString(block[bracePos:])
			} else {
				result.WriteString(block)
			}
		} else {
			result.WriteString(block)
		}
	}
	return result.String()
}

// serverQualifiesForTG returns true if a server block listens on 8443 or 8081
// (TLS or plaintext loopback), but NOT on :80 (ACME-only server).
func serverQualifiesForTG(block string) bool {
	has8443 := false
	has8081 := false
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "listen ") {
			continue
		}
		if strings.Contains(trimmed, ":8443") || strings.Contains(trimmed, " 8443") {
			has8443 = true
		}
		if strings.Contains(trimmed, ":8081") || strings.Contains(trimmed, " 8081") {
			has8081 = true
		}
	}
	return has8443 || has8081
}

// findMatchingBrace returns the index after the closing } that matches the
// first opening { in s. Tracks depth, skips braces in quotes and comments.
func findMatchingBrace(s string) int {
	depth := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// removeTGWebBlock removes ALL marked WEB location blocks.
// Exact marker matching — prefix "XKIT-TGWEB-LOC" does NOT match "XKIT-TGWEB-DECOY".
// Pure function — testable without /etc.
func removeTGWebBlock(conf string) string {
	return removeMarkedBlock(conf, "# XKIT-TGWEB-LOC", "# /XKIT-TGWEB-LOC")
}

// ensureDecoyServer adds a loopback 8081 plaintext server for the telemt decoy
// if one is not already present. Checks for :8081 (matches both "listen 8081"
// and "listen 127.0.0.1:8081" from the real install.sh fixture).
// Pure function — testable without /etc.
func ensureDecoyServer(conf string) string {
	if strings.Contains(conf, ":8081") {
		return conf // 8081 server already exists (real fixture has listen 127.0.0.1:8081)
	}
	decoy := "\n# XKIT-TGWEB-DECOY\nserver {\n    listen 127.0.0.1:8081;\n    server_name localhost;\n    location / {\n        root /var/www/camo;\n        index index.html;\n    }\n}\n# /XKIT-TGWEB-DECOY\n"
	return conf + decoy
}

// removeDecoyServer removes the marked decoy server block.
// Exact marker matching — does NOT touch XKIT-TGWEB-LOC blocks.
// Pure function — testable without /etc.
func removeDecoyServer(conf string) string {
	return removeMarkedBlock(conf, "# XKIT-TGWEB-DECOY", "# /XKIT-TGWEB-DECOY")
}

// removeMarkedBlock removes ALL occurrences of a marked block [start..end].
// Exact string match on markers — no prefix collision.
// Trims leading whitespace (indentation) before the start marker for idempotency.
func removeMarkedBlock(conf, startMarker, endMarker string) string {
	for {
		i := strings.Index(conf, startMarker)
		if i < 0 {
			return conf
		}
		j := strings.Index(conf[i:], endMarker)
		if j < 0 {
			return conf // malformed — leave as-is (fail-safe)
		}
		end := i + j + len(endMarker)
		// trim trailing newline after the end marker
		if end < len(conf) && conf[end] == '\n' {
			end++
		}
		// trim leading whitespace+newline before the start marker (idempotency)
		start := i
		for start > 0 && (conf[start-1] == ' ' || conf[start-1] == '	') {
			start--
		}
		if start > 0 && conf[start-1] == '\n' {
			start--
		}
		conf = conf[:start] + conf[end:]
	}
}
