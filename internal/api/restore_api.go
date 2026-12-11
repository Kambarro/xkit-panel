// restore_api.go — восстановление панели из архива через UI.
// POST /api/restore/analyze — multipart upload, read-only отчёт.
// POST /api/restore/apply — запуск восстановления.
// GET  /api/restore/status — прогресс/результат.
package api

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

const restoreMaxSize = 128 << 20 // 128 МБ

// restoreAnalyze — POST /api/restore/analyze (multipart upload).
// Принимает архив, распаковывает во временный каталог, read-only анализ.
func (s *Server) restoreAnalyze(w http.ResponseWriter, r *http.Request) {
	// Лимит размера
	r.Body = http.MaxBytesReader(w, r.Body, restoreMaxSize)
	if err := r.ParseMultipartForm(restoreMaxSize); err != nil {
		http.Error(w, "архив слишком большой (лимит 128 МБ)", 413)
		return
	}
	file, header, err := r.FormFile("archive")
	if err != nil {
		http.Error(w, "файл не загружен (поле archive)", 400)
		return
	}
	defer file.Close()

	// Сохранить во временный файл
	tmpFile, err := os.CreateTemp("", "xkit-restore-upload-*.tar.gz")
	if err != nil {
		http.Error(w, "временный файл: "+err.Error(), 500)
		return
	}
	defer os.Remove(tmpFile.Name())
	if _, err := io.Copy(tmpFile, file); err != nil {
		http.Error(w, "чтение архива: "+err.Error(), 500)
		return
	}
	tmpFile.Close()

	// Распаковка во временный каталог
	tmpDir, err := os.MkdirTemp("", "xkit-restore-analyze-*")
	if err != nil {
		http.Error(w, "временный каталог: "+err.Error(), 500)
		return
	}
	defer os.RemoveAll(tmpDir)

	if err := extractArchive(tmpFile.Name(), tmpDir); err != nil {
		http.Error(w, "архив повреждён: "+err.Error(), 400)
		return
	}

	// Анализ
	report := analyzeArchive(tmpDir, s)

	// Сохранить путь к архиву для apply (временный файл уже удалён — перезапишем)
	// Для apply нужен постоянный файл — сохраняем
	keepPath := filepath.Join(os.TempDir(), fmt.Sprintf("xkit-restore-pending-%d.tar.gz", time.Now().UnixNano()))
	if data, err := os.ReadFile(tmpFile.Name()); err == nil {
		os.WriteFile(keepPath, data, 0600)
	}
	report["archive_path"] = keepPath
	report["archive_name"] = header.Filename

	httpx.WriteJSON(w, report)
}

// restoreApply — POST /api/restore/apply {archive_path}.
// Запускает восстановление через xkit-panel restore.
func (s *Server) restoreApply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ArchivePath string `json:"archive_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ArchivePath == "" {
		http.Error(w, "archive_path обязателен", 400)
		return
	}
	if _, err := os.Stat(body.ArchivePath); err != nil {
		http.Error(w, "архив не найден", 400)
		return
	}
	// Записать маркер для статуса
	statusDir := "/var/lib/xkit-panel"
	os.MkdirAll(statusDir, 0755)
	statusFile := filepath.Join(statusDir, "restore-status.json")
	os.WriteFile(statusFile, []byte(`{"state":"running","started_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`), 0644)

	// Запустить restore в отдельном процессе (панель остановит сама себя)
	go func() {
		// Даём HTTP-ответу уйти, потом запускаем restore
		time.Sleep(2 * time.Second)
		// Запускаем restore через syscall.Exec — заменяет текущий процесс
		execPath, _ := os.Executable()
		_ = exec.Command(execPath, "restore", body.ArchivePath).Run()
	}()

	httpx.WriteJSON(w, map[string]any{"ok": true, "message": "восстановление запущено, панель перезапустится"})
}

// restoreStatus — GET /api/restore/status.
func (s *Server) restoreStatus(w http.ResponseWriter, r *http.Request) {
	statusFile := "/var/lib/xkit-panel/restore-status.json"
	data, err := os.ReadFile(statusFile)
	if err != nil {
		httpx.WriteJSON(w, map[string]any{"state": "idle"})
		return
	}
	var status map[string]any
	if err := json.Unmarshal(data, &status); err != nil {
		httpx.WriteJSON(w, map[string]any{"state": "idle"})
		return
	}
	// Если restore завершён >5 минут назад — считать idle
	if state, _ := status["state"].(string); state == "done" {
		if startedStr, _ := status["finished_at"].(string); startedStr != "" {
			if t, err := time.Parse(time.RFC3339, startedStr); err == nil && time.Since(t) > 5*time.Minute {
				os.Remove(statusFile)
				httpx.WriteJSON(w, map[string]any{"state": "idle"})
				return
			}
		}
	}
	httpx.WriteJSON(w, status)
}

// extractArchive — распаковать tar.gz в каталог.
func extractArchive(archive, dest string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		// Защита от path traversal
		if strings.Contains(hdr.Name, "..") {
			continue
		}
		target := filepath.Join(dest, hdr.Name)
		if !strings.HasPrefix(target, dest) {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(target, 0755)
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(target), 0755)
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode))
			if err != nil {
				continue
			}
			io.Copy(out, tr)
			out.Close()
		}
	}
	return nil
}

// analyzeArchive — read-only анализ распакованного архива.
func analyzeArchive(tmpDir string, s *Server) map[string]any {
	report := map[string]any{}

	// MANIFEST
	manifestPath := filepath.Join(tmpDir, "MANIFEST.txt")
	if data, err := os.ReadFile(manifestPath); err == nil {
		lines := strings.Split(string(data), "\n")
		for _, l := range lines {
			if strings.HasPrefix(l, "version:") {
				report["archive_version"] = strings.TrimSpace(strings.TrimPrefix(l, "version:"))
			}
			if strings.HasPrefix(l, "domain:") {
				report["archive_domain"] = strings.TrimSpace(strings.TrimPrefix(l, "domain:"))
			}
			if strings.HasPrefix(l, "created:") {
				report["archive_created"] = strings.TrimSpace(strings.TrimPrefix(l, "created:"))
			}
		}
	}

	// БД из архива — read-only
	dbPath := filepath.Join(tmpDir, "var/lib/xkit-panel/panel.db")
	report["has_db"] = false
	if _, err := os.Stat(dbPath); err == nil {
		report["has_db"] = true
		if st, err := store.Open(dbPath); err == nil {
			clients, _ := st.AllClients()
			nodes, _ := st.AllNodes()
			report["clients"] = len(clients)
			report["nodes"] = len(nodes)

			// Сравнение домена
			currentDomain := s.store.GetSetting("domain", "")
			archiveDomain, _ := report["archive_domain"].(string)
			if archiveDomain != "" && currentDomain != "" {
				report["domain_match"] = archiveDomain == currentDomain
			}

			// SSH-порт в архиве
			archiveSSHPort := st.GetSetting("ssh_port", "")
			if archiveSSHPort != "" {
				report["archive_ssh_port"] = archiveSSHPort
			}
			st.Close()
		}
	}

	// node_key
	_, err := os.Stat(filepath.Join(tmpDir, "var/lib/xkit-panel/node_key"))
	report["has_node_key"] = err == nil

	// camo-custom
	camoDir := filepath.Join(tmpDir, "var/www/camo-custom")
	report["has_camo_custom"] = false
	if entries, err := os.ReadDir(camoDir); err == nil && len(entries) > 0 {
		report["has_camo_custom"] = true
	}

	// xray config
	_, err = os.Stat(filepath.Join(tmpDir, "usr/local/etc/xray/config.json"))
	report["has_xray_config"] = err == nil

	// Предупреждения
	var warnings []string
	if match, ok := report["domain_match"].(bool); ok && !match {
		warnings = append(warnings, "домен в архиве не совпадает с текущим — старые ссылки подписок перестанут работать")
	}
	if !report["has_node_key"].(bool) {
		warnings = append(warnings, "SSH-ключ нод отсутствует — ноды придётся переподключить")
	}
	warnings = append(warnings, "TLS из архива не используется — сертификат выпущен заново")
	warnings = append(warnings, "пароль и секретный путь текущей панели НЕ меняются")
	warnings = append(warnings, "SSH-порт текущий сохраняется (не из архива)")
	report["warnings"] = warnings

	// Что переносится
	report["transfers"] = []string{
		"клиенты, ноды, сквады, протоколы, настройки",
		"Xray config (REALITY ключи, outbounds)",
		"tunnel.env (uuid каскада)",
		"node_key + known_hosts (если есть)",
		"camo-custom (если есть)",
	}

	return report
}
