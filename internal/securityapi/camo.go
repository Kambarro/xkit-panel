package securityapi

// camo.go — сайт-прикрытие (этап 1.4, шаг 2.6). Пользовательский сайт
// (/var/www/camo-custom/) не сбрасывается при обновлении панели; дефолтный
// шаблон (/var/www/camo/) — fallback, nginx смотрит custom → default.

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/nginxlock"
	"github.com/kambarro/xkit-panel/internal/util"
)

const (
	camoCustomDir  = "/var/www/camo-custom"
	camoDefaultDir = "/var/www/camo"
)

var camoUploadMu sync.Mutex

func (a *API) CamoStatus(w http.ResponseWriter, r *http.Request) {
	dir := camoDefaultDir
	custom := false
	if _, err := os.Stat(filepath.Join(camoCustomDir, "index.html")); err == nil {
		dir = camoCustomDir
		custom = true
	}
	var files int
	var size int64
	filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files++
			size += info.Size()
		}
		return nil
	})
	httpx.WriteJSON(w, map[string]any{
		"custom": custom, "files": files, "size_kb": size / 1024,
		"domain": a.domainName(),
	})
}

func (a *API) CamoUpload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(10 << 20); err != nil {
		http.Error(w, "multipart: "+err.Error(), http.StatusBadRequest)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "файл не получен", 400)
		return
	}
	defer file.Close()
	if !strings.HasSuffix(strings.ToLower(header.Filename), ".zip") {
		http.Error(w, "нужен ZIP-архив", 400)
		return
	}
	// сохраняю во временный файл
	tmp, err := os.CreateTemp("", "camo-*.zip")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, file); err != nil {
		tmp.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tmp.Close(); err != nil {
		http.Error(w, "close upload temp: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// валидация ZIP: index.html обязателен, без php/cgi, размер
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		http.Error(w, "невалидный ZIP: "+err.Error(), 400)
		return
	}
	defer zr.Close()
	hasIndex := false
	var totalSize int64
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if !filepath.IsLocal(f.Name) {
			http.Error(w, "недопустимый путь в архиве", http.StatusBadRequest)
			return
		}
		ext := filepath.Ext(name)
		if ext == ".php" || ext == ".py" || ext == ".cgi" || ext == ".sh" || ext == ".exe" {
			http.Error(w, "серверные скрипты запрещены: "+f.Name, 400)
			return
		}
		if name == "index.html" || strings.HasSuffix(name, "/index.html") {
			hasIndex = true
		}
		if f.UncompressedSize64 > uint64((10<<20)-totalSize) {
			http.Error(w, "распакованный размер > 10 МБ", http.StatusBadRequest)
			return
		}
		totalSize += int64(f.UncompressedSize64)
	}
	if !hasIndex {
		http.Error(w, "index.html не найден в архиве", http.StatusBadRequest)
		return
	}
	// Используем уникальный staging на том же filesystem и сериализуем swap-запросы.
	camoUploadMu.Lock()
	defer camoUploadMu.Unlock()
	stagingDir, err := os.MkdirTemp(filepath.Dir(camoCustomDir), ".camo-upload-")
	if err != nil {
		http.Error(w, "staging dir: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(stagingDir)
	if err := extractCamoArchive(zr.File, stagingDir); err != nil {
		http.Error(w, "extract: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := replaceCamoDirectory(stagingDir, camoCustomDir, syncCamoNginxLocked); err != nil {
		http.Error(w, "replace camo site: "+err.Error(), http.StatusInternalServerError)
		return
	}
	a.Store.AddEvent("camo", "ok", fmt.Sprintf("пользовательский сайт загружен (%s, %d файлов)", header.Filename, len(zr.File)), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "files": len(zr.File)})
}

func extractCamoArchive(files []*zip.File, root string) error {
	for _, f := range files {
		if !filepath.IsLocal(f.Name) {
			return fmt.Errorf("недопустимый путь в архиве: %q", f.Name)
		}
		target := filepath.Join(root, filepath.FromSlash(f.Name))
		rel, err := filepath.Rel(root, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("недопустимый путь в архиве: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return fmt.Errorf("create directory %s: %w", f.Name, err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return fmt.Errorf("create parent for %s: %w", f.Name, err)
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("open %s in ZIP: %w", f.Name, err)
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
		if err != nil {
			_ = rc.Close()
			return fmt.Errorf("create %s: %w", f.Name, err)
		}
		_, copyErr := io.Copy(out, rc)
		outErr := out.Close()
		inErr := rc.Close()
		if copyErr != nil || outErr != nil || inErr != nil {
			return fmt.Errorf("write %s: %w", f.Name, errors.Join(copyErr, outErr, inErr))
		}
	}
	// MkdirTemp (вызывающая сторона) создаёт root с 0700 — nginx worker
	// (user nginx) не traverse корень camo-custom после rename → 403 Forbidden.
	// Явно ставим 0755, чтобы nginx мог читать сайт.
	if err := os.Chmod(root, 0755); err != nil {
		return fmt.Errorf("chmod site root: %w", err)
	}
	return nil
}

// replaceCamoDirectory сохраняет старый сайт до успешной установки и проверки
// nginx. Если postSwap падает, новый каталог снимается, старый возвращается.
func replaceCamoDirectory(stagingDir, activeDir string, postSwap func() error) error {
	parent := filepath.Dir(activeDir)
	if filepath.Dir(stagingDir) != parent {
		return fmt.Errorf("staging и active должны находиться на одном filesystem")
	}
	// Recovery must see the site and nginx root together, including on rollback.
	release, err := nginxlock.Acquire()
	if err != nil {
		return err
	}
	defer release()
	backupDir, err := os.MkdirTemp(parent, ".camo-backup-")
	if err != nil {
		return fmt.Errorf("create backup slot: %w", err)
	}
	if err := os.Remove(backupDir); err != nil {
		return fmt.Errorf("prepare backup slot: %w", err)
	}
	hadActive := false
	if _, err := os.Lstat(activeDir); err == nil {
		if err := os.Rename(activeDir, backupDir); err != nil {
			return fmt.Errorf("move old site to backup: %w", err)
		}
		hadActive = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect old site: %w", err)
	}
	restore := func(cause error) error {
		removeErr := os.RemoveAll(activeDir)
		var restoreErr error
		if hadActive {
			restoreErr = os.Rename(backupDir, activeDir)
		}
		return errors.Join(cause, wrapError("remove failed new site", removeErr), wrapError("restore old site", restoreErr))
	}
	if err := os.Rename(stagingDir, activeDir); err != nil {
		return restore(fmt.Errorf("install staged site: %w", err))
	}
	if postSwap != nil {
		if err := postSwap(); err != nil {
			return restore(fmt.Errorf("post-swap validation: %w", err))
		}
	}
	if hadActive {
		if err := os.RemoveAll(backupDir); err != nil {
			log.Printf("camo: new site installed but old backup %s could not be removed: %v", backupDir, err)
		}
	}
	return nil
}

func wrapError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func (a *API) SyncCamoNginx() error {
	release, err := nginxlock.Acquire()
	if err != nil {
		return err
	}
	defer release()
	return syncCamoNginxLocked()
}

func syncCamoNginxLocked() error {
	root := camoDefaultDir
	if _, err := os.Stat(filepath.Join(camoCustomDir, "index.html")); err == nil {
		root = camoCustomDir
	}
	return syncCamoNginxAt("/etc/nginx/conf.d/xkit-panel.conf", root, func(args ...string) error {
		cmd := exec.Command(args[0], args[1:]...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}

func syncCamoNginxAt(confPath, root string, run func(args ...string) error) error {
	original, err := os.ReadFile(confPath)
	if err != nil {
		return fmt.Errorf("read nginx config: %w", err)
	}
	lines := strings.Split(string(original), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "root /var/www/camo") {
			// Пересобираем строку целиком: fields[1] содержит ';', и наивный
			// Replace(fields[1], root) съедал ';' → nginx: invalid number of
			// arguments in root. Сохраняем отступ, ставим root <path>;.
			indent := line[:len(line)-len(strings.TrimLeft(line, " 	"))]
			lines[i] = indent + "root " + root + ";"
		}
	}
	updated := []byte(strings.Join(lines, "\n"))
	if err := balancer.WriteConfigAtomic(confPath, updated); err != nil {
		return fmt.Errorf("write nginx config: %w", err)
	}
	restoreConfig := func(cause error, reloadOld bool) error {
		restoreErr := balancer.WriteConfigAtomic(confPath, original)
		var reloadErr error
		if restoreErr == nil && reloadOld {
			reloadErr = run("systemctl", "reload", "nginx")
		}
		return errors.Join(cause, wrapError("restore nginx config", restoreErr), wrapError("reload restored nginx config", reloadErr))
	}
	if err := run("nginx", "-t"); err != nil {
		return restoreConfig(fmt.Errorf("nginx -t: %w", err), false)
	}
	if err := run("systemctl", "reload", "nginx"); err != nil {
		return restoreConfig(fmt.Errorf("reload nginx: %w", err), true)
	}
	return nil
}

func (a *API) CamoGenerate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Seed string `json:"seed"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	seed := body.Seed
	if seed == "" {
		seed = util.RandomHex(32)
	}
	// вызов sitegen.py
	cmd := exec.Command("python3", "/usr/local/lib/xkit-panel/camo_sitegen.py", "--seed", seed, "--out", camoDefaultDir, "--domain", a.domainName())
	out, err := cmd.CombinedOutput()
	if err != nil {
		http.Error(w, "sitegen: "+string(out), 500)
		return
	}
	a.Store.SetSetting("camo_seed", seed)
	a.Store.AddEvent("camo", "ok", "Сгенерирован новый сайт-прикрытие (seed "+seed[:8]+"…)", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "seed": seed})
}

// domainName — домен мастера для ссылок в camo-сайте.
func (a *API) domainName() string {
	if a.afDomain == nil {
		return ""
	}
	return a.afDomain()
}
