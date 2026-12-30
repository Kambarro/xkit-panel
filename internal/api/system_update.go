package api

// Обновление компонентов МАСТЕРА (xray/nginx) прямо из UI «Версии компонентов».
// УРОК (владелец): релизы и бета отдельно; обновление с подтверждением; xray —
// горячий рестарт + RestoreInbounds + SyncRules (иначе клиенты DIRECT).
// nginx — apt (системный пакет). Панель — самообновление позже (релиз-инфраструктура).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/restore"
	"github.com/kambarro/xkit-panel/internal/systemapi"
	"github.com/kambarro/xkit-panel/internal/xrayupdate"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// xrayPinnedVersion — ИНВАРИАНТ деплоя: версия xray-бинаря, который панель
// ставит на мастер/ноды (install.sh XRAY_PIN, дефолт update-путей), ОБЯЗАНА
// совпадать с xray-core в go.mod панели: gRPC wire-format routing/hysteria
// ломается между схемами (живой баг: панель v1.260327.0 + ядро 26.11.9 →
// ReplaceRules «invalid wire-format», balancer/survey/failover мертвы).
// Поднял go.mod — подними здесь и XRAY_PIN в install.sh, и наоборот.
const xrayPinnedVersion = "26.12.22"

// xrayVersions — GET /api/system/xray-versions: текущая + стабильные + бета (для мастера).
func (s *Server) xrayVersions(w http.ResponseWriter, r *http.Request) {
	cur := systemapi.ExtractVer(systemapi.CmdOut("/usr/local/bin/xray", "version"))
	stable, beta := xrayReleaseChoices()
	if len(beta) > 4 {
		beta = beta[:4]
	}
	w.Header().Set("Cache-Control", "no-store")
	result := map[string]any{"current": cur, "pinned": xrayPinnedVersion, "stable": stable, "beta": beta}
	// Unavailable inventory must not prevent a manual master-only update.
	if s.store != nil && s.ownerSessionStatus(r) == http.StatusOK {
		if plan, err := s.fleetPlan(r.Context()); err == nil {
			result["fleet"] = plan
		}
	}
	writeJSON(w, result)
}

func xrayReleaseChoices() (stable, beta []string) {
	full := githubReleasesFull("XTLS/Xray-core", 14)
	for _, rel := range full {
		if rel.Prerelease {
			beta = append(beta, rel.Tag)
		} else {
			stable = append(stable, rel.Tag)
		}
	}
	if len(stable) > 8 {
		stable = stable[:8]
	}
	return stable, beta
}

// systemUpdate — POST /api/system/update {component, version}.
// component=xray: скачать релиз GitHub, заменить бинарь, рестарт + restore.
// component=nginx: apt-get install nginx (стабильный из nginx.org репо).
func (s *Server) systemUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Component string `json:"component"`
		Version   string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Component == "" {
		http.Error(w, "component обязателен", 400)
		return
	}
	switch req.Component {
	case "xray":
		if !s.fleet.gate.TryRLock() {
			http.Error(w, "Идёт общее обновление Xray", 409)
			return
		}
		defer s.fleet.gate.RUnlock()
		ver := req.Version
		if ver == "" {
			ver = xrayPinnedVersion // дефолт — парная версия (инвариант go.mod ↔ бинарь)
		}
		// SEC-01: версия строго X.Y.Z (xrayupdate.ScriptWithOptions тоже валидирует).
		if !validVersion(ver) {
			http.Error(w, "version: формат X.Y.Z", 400)
			return
		}
		if !knownXrayVersion(ver) {
			http.Error(w, "неизвестная версия xray (нет в релизах GitHub)", 400)
			return
		}
		// Канонический безопасный updater: xrayupdate.ScriptWithOptions генерирует
		// transient systemd-run Type=exec job. SHA256 dgst + ELF/version + config
		// test ДО stop, atomic backup binary/config, rollback при start failure.
		// LockPath делит с restore gate → update/restore не конфликтуют.
		script, err := xrayupdate.ScriptWithOptions(ver, xrayupdate.Options{
			LockPath: restoreDBPath() + ".restore.lock",
		})
		if err != nil {
			http.Error(w, "xray update script: "+err.Error(), 400)
			return
		}
		// stdout = версия на успех; stderr = текст ошибки (не JSON).
		stdout, stderr, runErr := xrayUpdateRun(script)
		// Reconnect+RestoreInbounds ВСЕГДА — после restart ИЛИ rollback динамические
		// users теряются; один new version print ≠ runtime готов.
		go s.reconcileXray()
		if runErr != nil {
			http.Error(w, "обновление xray: "+stderr+stdout, 500)
			return
		}
		newVer := strings.TrimSpace(stdout)
		s.store.AddEvent("system_update", "ok", fmt.Sprintf("мастер: xray → %s", newVer), "{}")
		writeJSON(w, map[string]any{"ok": true, "component": "xray", "version": newVer})
	case "nginx":
		out, err := exec.Command("bash", "-c", "apt-get update -qq && apt-get install -y -qq --only-upgrade nginx 2>&1 | tail -3; nginx -v 2>&1").CombinedOutput()
		if err != nil {
			http.Error(w, "обновление nginx: "+string(out), 500)
			return
		}
		exec.Command("systemctl", "reload", "nginx").Run()
		s.store.AddEvent("system_update", "ok", "мастер: nginx обновлён", "{}")
		writeJSON(w, map[string]any{"ok": true, "component": "nginx", "output": strings.TrimSpace(string(out))})
	default:
		http.Error(w, "component: xray|nginx (панель — самообновление)", 400)
	}
}

// xrayUpdateRun — injectable exec runner для xray update script.
// stdout = версия на успех; stderr = текст ошибки. Тесты подменяют.
var xrayUpdateRun = func(script string) (stdout, stderr string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err = cmd.Run()
	return out.String(), errb.String(), err
}

// reconcileXrayHook — test override: если не nil, вызывается вместо серверного
// reconcileXrayServer. В production = nil → handler вызывает s.reconcileXrayServer().
var reconcileXrayHook func()

// reconcileXrayServer — Reconnect gRPC + RestoreInbounds после xray restart/rollback.
// Динамические users теряются при любом restart ядра (success ИЛИ rollback).
func (s *Server) reconcileXrayServer() {
	time.Sleep(3 * time.Second)
	if s.xray != nil {
		s.xray.Reconnect()
	}
	s.RestoreInbounds()
}

// reconcileXray Dispatch: test hook или серверный reconcile.
func (s *Server) reconcileXray() {
	if reconcileXrayHook != nil {
		reconcileXrayHook()
		return
	}
	s.reconcileXrayServer()
}

// After five consecutive previews the short feed contains no MAIN. Use the
// same stable-only fallback as the explicit version picker for check and apply.
func panelStableReleases() []string {
	tags := githubReleases("kambarro/xkit-panel", 1)
	if len(tags) == 0 {
		tags = githubReleases("kambarro/xkit-panel", 10)
	}
	return tags
}

// GET /api/system/panel-update — проверка обновления панели (GitHub releases).
func (s *Server) panelUpdateCheck(w http.ResponseWriter, r *http.Request) {
	rels := panelStableReleases()
	latest := ""
	if len(rels) > 0 {
		latest = rels[0]
	}
	available := latest != "" && latest != s.version && latest != "v"+s.version
	writeJSON(w, map[string]any{
		"current":          s.version,
		"latest":           latest,
		"update_available": available,
	})
}

// knownXrayVersion — SEC-01: версия должна присутствовать в списке релизов
// XTLS/Xray-core (стабильные + бета, как в UI «Версии компонентов»).
// При недоступном списке (пусто) — пропускаем только pinned default
// (инвариант go.mod ↔ бинарь), не любую версию.
func knownXrayVersion(ver string) bool {
	rels := githubReleasesFull("XTLS/Xray-core", 14)
	if len(rels) == 0 {
		return ver == xrayPinnedVersion
	}
	for _, rel := range rels {
		if rel.Tag == ver {
			return true
		}
	}
	return false
}

// verifyReleaseFile — SEC-05: скачать SHA256SUMS + SHA256SUMS.sig релиза,
// проверить Ed25519-подпись (ssh-keygen -Y verify, namespace xkit-release,
// ключ — embedded assets/allowed_signers), затем SHA-256 скачанного файла.
// Любая проверка не прошла → ошибка, установка ЗАПРЕЩЕНА.
func verifyReleaseFile(tag, assetName, filePath string) error {
	dir, err := os.MkdirTemp("", "xkit-verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	base := fmt.Sprintf("https://github.com/kambarro/xkit-panel/releases/download/%s", tag)
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	sigPath := filepath.Join(dir, "SHA256SUMS.sig")

	for _, dl := range []struct{ url, path string }{
		{base + "/SHA256SUMS", sumsPath},
		{base + "/SHA256SUMS.sig", sigPath},
	} {
		if out, err := exec.Command("curl", "-fsSL", "--max-time", "30", "-o", dl.path, dl.url).CombinedOutput(); err != nil {
			return fmt.Errorf("скачивание %s: %v: %s", filepath.Base(dl.path), err, out)
		}
	}
	return VerifyLocalRelease(assetName, filePath, sumsPath, sigPath)
}

// VerifyLocalRelease checks the signed manifest with the embedded release key.
// Never write a trust anchor into the directory holding downloaded files.
func VerifyLocalRelease(assetName, filePath, sumsPath, sigPath string) error {
	dir, err := os.MkdirTemp("", "xkit-anchor-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	signersPath := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signersPath, []byte(allowedSigners), 0600); err != nil {
		return err
	}
	sums, err := os.ReadFile(sumsPath)
	if err != nil {
		return err
	}
	verify := exec.Command("ssh-keygen", "-Y", "verify", "-f", signersPath,
		"-I", "xkit-release", "-n", "xkit-release", "-s", sigPath)
	verify.Stdin = bytes.NewReader(sums)
	if out, err := verify.CombinedOutput(); err != nil {
		return fmt.Errorf("подпись релиза НЕВЕРНА (ssh-keygen -Y verify): %v: %s", err, out)
	}
	// SHA-256 конкретного артефакта из подписанного SHA256SUMS
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == assetName {
			want = fields[0]
			break
		}
	}
	if want == "" {
		return fmt.Errorf("артефакт %s отсутствует в SHA256SUMS", assetName)
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	got := fmt.Sprintf("%x", sha256.Sum256(data))
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("SHA-256 %s НЕ СОВПАЛ (want %s, got %s)", assetName, want, got)
	}
	return nil
}

const panelRestartDelay = 500 * time.Millisecond
const panelUpdateDownloadTimeout = 1800 * time.Second

type panelUpdateState struct {
	Status  string
	Version string
	Err     string
	BinPath string
	Channel string // main (stable) | dev (prerelease)
	Tag     string // pinned specific tag (not auto-latest)
	SHA256  string
	Build   panelupdate.BuildInfo
	JobID   string
	Route   *updateRoute

	progress panelDownloadProgress
}

// githubReleasesFull отдаёт версии без v для UI; GitHub download URL требует исходный v-тег.
func panelReleaseDownloadTag(tag string) string { return "v" + strings.TrimPrefix(tag, "v") }

// Тесты подменяют обе стадии вместе, без сети и подписи тестового ELF.
var panelUpdateDownload func(downloadTag, assetName, tmp string) error

var panelUpdateInstall = func(binPath string) error {
	if out, err := exec.Command("install", "-m755", binPath, "/usr/local/bin/xkit-panel").CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

var panelUpdateRestart = func() {
	exec.Command("systemctl", "restart", "xkit-panel").Run()
}

func (s *Server) panelUpdateSnapshot() panelUpdateState {
	s.panelUpdateMu.Lock()
	// A prerequisite failure may finish without restarting this HTTP process.
	if s.panelUpdate.Status == "installing" && s.panelUpdate.JobID != "" {
		if result, err := panelupdate.ReadUpdateResult(s.resultPath()); err == nil && result != nil && result.JobID == s.panelUpdate.JobID {
			switch result.Status {
			case "failed", "rolled_back":
				s.panelUpdate.Status = "error"
				s.panelUpdate.Err = result.Error
				if s.panelUpdate.Err == "" {
					s.panelUpdate.Err = result.RollbackReason
				}
			case "applied":
				s.panelUpdate.Status = "applied"
			}
		}
	}
	state := s.panelUpdate
	s.panelUpdateMu.Unlock()
	if state.Status == "" {
		state.Status = "idle"
	}
	return state
}

// GET /api/system/panel-update/status — состояние фоновой загрузки/установки.
func (s *Server) panelUpdateStatus(w http.ResponseWriter, r *http.Request) {
	state := s.panelUpdateSnapshot()
	p := state.progress
	var idle int64
	if state.Status != "downloading" {
		p = panelDownloadProgress{}
	} else if !p.lastByte.IsZero() {
		idle = int64(time.Since(p.lastByte) / time.Second)
	}
	var encrypted bool
	if state.Status == "ready" && s.backupMgr != nil {
		protected, err := s.backupMgr.Encrypted()
		encrypted = protected || err != nil
	}
	writeJSON(w, map[string]any{
		"backup_encrypted": encrypted,
		"status":           state.Status, "version": state.Version, "channel": state.Channel, "job_id": state.JobID, "error": state.Err,
		"route": state.Route,
		"phase": p.phase, "downloaded_bytes": p.size, "total_bytes": p.total, "bytes_per_sec": p.rate, "idle_seconds": idle,
	})
}

// POST /api/system/panel-update — запустить фоновые download+verify.
// ДЕФЕКТ #1: githubReleasesFull(...,1) без фильтра выбирал prerelease.
// Используем githubReleases (только стабильные) — как panelUpdateCheck.
// Channel/tag: {channel:"main"|"dev", tag:"X.Y.Z"|"X.Y.Z-dev.N"}.
// Без body → latest stable (backward compat). Tag pin — не auto-latest override.
func (s *Server) panelUpdateApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Channel  string `json:"channel"`
		Tag      string `json:"tag"`
		AfterJob string `json:"after_job_id"`
	}
	// Пустой body → default main/latest (backward compat)
	if r.Body != nil {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		if err := decoder.Decode(&req); err != io.EOF && (err != nil || decoder.Decode(new(any)) != io.EOF) {
			http.Error(w, "некорректный JSON", http.StatusBadRequest)
			return
		}
	}
	channel := req.Channel
	if channel == "" {
		channel = "main"
	}
	if !panelupdate.ValidChannel(channel) {
		http.Error(w, "channel: main|dev", 400)
		return
	}

	tag := req.Tag
	if req.AfterJob != "" && tag == "" {
		updateConflict(w, "продолжение требует точной версии")
		return
	}
	if tag == "" {
		// Auto-latest for channel: main → stable, dev → prerelease
		if channel == "dev" {
			devRels := devReleases("kambarro/xkit-panel", 5)
			if len(devRels) == 0 {
				http.Error(w, "нет опубликованных dev-сборок", 404)
				return
			}
			tag = devRels[0]
		} else {
			tags := panelStableReleases()
			if len(tags) == 0 {
				http.Error(w, "не удалось получить стабильные релизы", 500)
				return
			}
			tag = tags[0]
		}
	}
	// Validate tag matches channel format (SEC: no shell injection)
	if !panelupdate.ValidTag(tag, channel) {
		http.Error(w, fmt.Sprintf("tag %q не соответствует каналу %q", tag, channel), 400)
		return
	}
	if !validVersion(strings.TrimPrefix(tag, "v")) && channel == "main" {
		http.Error(w, "некорректный тег релиза", 500)
		return
	}
	selection, err := s.updateSelection(tag, req.AfterJob)
	if err != nil {
		updateConflict(w, err.Error())
		return
	}
	tag, channel = selection.Version, selection.Channel

	// The independent install job takes the shared lock and captures the final
	// verified backup after quiesce; downloading never mutates the baseline.
	arch := "linux-64"
	if out, _ := exec.Command("uname", "-m").Output(); strings.Contains(string(out), "aarch64") {
		arch = "linux-arm64-v8a"
	}
	assetName := "xkit-panel-" + arch

	s.panelUpdateSnapshot() // reconcile a completed worker before accepting a new selection
	s.panelUpdateMu.Lock()
	state := s.panelUpdate
	same := state.Version == tag && state.Channel == channel && state.Route.sameSelection(selection.Route)
	if state.Status == "downloading" || state.Status == "installing" || (state.Status == "ready" && same) {
		s.panelUpdateMu.Unlock()
		if !same {
			updateConflict(w, "другая сборка уже загружается или устанавливается")
			return
		}
		writeJSON(w, map[string]any{"ok": true, "status": state.Status, "version": state.Version, "channel": state.Channel, "route": state.Route})
		return
	}
	if state.BinPath != "" {
		os.Remove(state.BinPath)
		os.Remove(filepath.Dir(state.BinPath))
	}
	selection.Status = "downloading"
	selection.progress = panelDownloadProgress{phase: "connecting", lastByte: time.Now()}
	s.panelUpdate = selection
	s.panelUpdateMu.Unlock()

	go s.panelUpdateFetch(tag, assetName)
	writeJSON(w, map[string]any{"ok": true, "status": "downloading", "version": tag, "channel": channel, "route": selection.Route})
}

var panelUpdateInspect = func(path, tag, channel string) (panelupdate.BuildInfo, error) {
	info, err := panelupdate.InspectBuild(path)
	if err != nil {
		return info, err
	}
	if strings.TrimPrefix(info.Version, "v") != strings.TrimPrefix(tag, "v") || info.Channel != channel {
		return info, fmt.Errorf("идентификатор сборки не соответствует выбранному релизу/каналу")
	}
	return info, nil
}

func (s *Server) panelUpdateFetch(tag, assetName string) {
	tmpDir, err := os.MkdirTemp("", "xkit-panel-update-")
	tmp := ""
	if err == nil {
		tmp = filepath.Join(tmpDir, assetName)
		err = s.downloadPanelRelease(panelReleaseDownloadTag(tag), assetName, tmp)
	}
	if err != nil {
		if tmpDir != "" {
			os.RemoveAll(tmpDir)
		}
		s.panelUpdateMu.Lock()
		s.panelUpdate.Status = "error"
		s.panelUpdate.Err = err.Error()
		s.panelUpdate.BinPath = ""
		s.panelUpdateMu.Unlock()
		if s.store != nil {
			s.store.AddEvent("system_update", "error", "обновление панели отклонено: "+err.Error(), "{}")
		}
		return
	}
	// Arch validation: проверяем ELF + правильную архитектуру ДО ready.
	// Предотвращает установку wrong-arch/corrupt бинаря.
	arch := strings.TrimPrefix(assetName, "xkit-panel-")
	if err := panelupdate.ValidateBinary(tmp, arch); err != nil {
		if tmpDir != "" {
			os.RemoveAll(tmpDir)
		}
		s.panelUpdateMu.Lock()
		s.panelUpdate.Status = "error"
		s.panelUpdate.Err = "валидация бинаря: " + err.Error()
		s.panelUpdate.BinPath = ""
		s.panelUpdateMu.Unlock()
		if s.store != nil {
			s.store.AddEvent("system_update", "error", "бинарь отклонён (arch/ELF): "+err.Error(), "{}")
		}
		return
	}
	if err := os.Chmod(tmp, 0700); err != nil {
		os.RemoveAll(tmpDir)
		s.panelUpdateMu.Lock()
		s.panelUpdate.Status = "error"
		s.panelUpdate.Err = err.Error()
		s.panelUpdate.BinPath = ""
		s.panelUpdateMu.Unlock()
		return
	}
	channel := s.panelUpdateSnapshot().Channel
	if channel == "" {
		channel = "main"
	}
	info, inspectErr := panelUpdateInspect(tmp, tag, channel)
	digest, digestErr := panelupdate.FileDigest(tmp)
	if inspectErr != nil || digestErr != nil {
		os.RemoveAll(tmpDir)
		s.panelUpdateMu.Lock()
		s.panelUpdate.Status = "error"
		s.panelUpdate.Err = fmt.Sprintf("проверка сборки: %v %v", inspectErr, digestErr)
		s.panelUpdate.BinPath = ""
		s.panelUpdateMu.Unlock()
		return
	}
	s.panelUpdateMu.Lock()
	s.panelUpdate.Status = "ready"
	s.panelUpdate.BinPath = tmp
	s.panelUpdate.SHA256 = digest
	s.panelUpdate.Build = info
	s.panelUpdate.Err = ""
	s.panelUpdateMu.Unlock()
}

// devReleases — только prerelease релизы (dev channel).
func devReleases(repo string, n int) []string {
	var tags []string
	for _, r := range githubReleasesFull(repo, n+4) {
		if r.Prerelease && panelupdate.ValidTag(r.Tag, "dev") {
			tags = append(tags, r.Tag)
			if len(tags) >= n {
				break
			}
		}
	}
	return tags
}

// panelUpdateReleases — GET /api/system/panel-update/releases?channel=main|dev
// Список доступных релизов по каналу. UI использует для выбора конкретной версии.
func (s *Server) panelUpdateReleases(w http.ResponseWriter, r *http.Request) {
	channel := r.URL.Query().Get("channel")
	if channel == "" {
		channel = "main"
	}
	if !panelupdate.ValidChannel(channel) {
		http.Error(w, "channel: main|dev", http.StatusBadRequest)
		return
	}
	stable := githubReleases("kambarro/xkit-panel", 10)
	dev := devReleases("kambarro/xkit-panel", 10)
	installed := panelupdate.CurrentBuild()
	if installed.Version == "" {
		installed.Version = s.version
	}
	writeJSON(w, map[string]any{
		"current":   s.version,
		"stable":    stable,
		"installed": installed,
		"dev":       dev,
		"channel":   channel,
	})
}

// panelUpdateAcquireLock — exclusive non-blocking flock на restoreDBPath()+".restore.lock".
// Тот же файл что restore.Apply и xrayupdate ScriptWithOptions — единый gate против
// concurrent update/restore/recovery. Durable: держится пока жив fd (процесс).
func panelUpdateAcquireLock() (func(), error) { return panelupdate.AcquireJob(restoreDBPath()) }

// Compatibility helper retained for callers of the old preflight API. Runtime
// installs use the independent worker's final snapshot after quiesce.
func prepareDevBackup(binPath, dbPath, baselineDir, listenAddr string) error {
	if _, err := panelupdate.VerifySnapshot(baselineDir); err == nil {
		return nil
	}
	info := panelupdate.CurrentBuild()
	info.Channel = "main"
	return panelupdate.CreateSnapshot(panelupdate.SnapshotSpec{BinPath: binPath, DBPath: dbPath, Dir: baselineDir, Build: info})
}

// POST /api/system/panel-update/install — установить уже проверенный бинарь один раз.
var panelUpdateJobStart = func(s *Server, state panelUpdateState) (string, error) {
	cfg := panelupdate.RecoveryConfig{DB: restoreDBPath(), HealthURL: s.HealthURL(), Result: s.resultPath()}.Defaults()
	if err := panelupdate.RecoveryReady(cfg); err != nil {
		self, e := os.Executable()
		if e != nil {
			return "", e
		}
		if e = panelupdate.InstallRecovery(cfg, self, allowedSigners); e != nil {
			return "", fmt.Errorf("independent recovery is not ready: %w", e)
		}
	}
	job := panelupdate.JobPlan{Tag: state.Version, Channel: state.Channel, Candidate: state.BinPath, Download: state.BinPath, SHA256: state.SHA256, Timeout: 90}
	if state.Route != nil {
		job.RouteTarget = state.Route.Target
	}
	return panelupdate.StartJob(cfg, job)
}

func (s *Server) panelUpdateInstall(w http.ResponseWriter, r *http.Request) {
	selected, parseErr := readInstallSelection(w, r)
	if parseErr != nil {
		updateConflict(w, "неверное подтверждение обновления")
		return
	}
	s.panelUpdateSnapshot()
	if restore.RestoreLockHeld(restoreDBPath()) {
		updateConflict(w, "update/restore уже выполняется")
		return
	}
	s.panelUpdateMu.Lock()
	state := s.panelUpdate
	if state.Status != "ready" {
		s.panelUpdateMu.Unlock()
		updateConflict(w, "обновление не готово")
		return
	}
	if state.Channel == "" {
		state.Channel = "main"
	}
	if state.SHA256 == "" {
		s.panelUpdateMu.Unlock()
		updateConflict(w, "нет проверенной контрольной суммы сборки")
		return
	}
	if err := s.confirmUpdateStep(state, selected); err != nil {
		s.panelUpdateMu.Unlock()
		updateConflict(w, err.Error())
		return
	}
	// Legacy --check-db confirms the schema, not the meaning of new health
	// states. Do not hand an unresolved route or an open DNS vote to it.
	if s.store == nil || !s.store.DNSUpdateReady(r.Context()) {
		s.panelUpdateMu.Unlock()
		updateConflict(w, "Сначала завершите сверку DNS и дождитесь подтверждения состояния нод")
		return
	}
	s.panelUpdate.Status = "installing"
	s.panelUpdateMu.Unlock()
	job, err := panelUpdateJobStart(s, state)
	s.panelUpdateMu.Lock()
	if err != nil {
		s.panelUpdate.Status = "error"
		s.panelUpdate.Err = err.Error()
	} else {
		s.panelUpdate.JobID = job
	}
	s.panelUpdateMu.Unlock()
	if err != nil {
		http.Error(w, "установка не начата: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "status": "installing", "version": state.Version, "channel": state.Channel, "job_id": job, "route": state.Route})
}
