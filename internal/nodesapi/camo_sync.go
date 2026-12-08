package nodesapi

// camo_sync.go — синхронизация camo-сайта мастера на ноды.
// Инвариант кластера: мастер и ноды = ОДИН камуфляж. При наличии custom-сайта
// (/var/www/camo-custom) он копируется на ноду целиком (полная копия, без
// вариации — пользовательский HTML не имеет brand-плейсхолдеров для подмены).
// При отсутствии custom нода получает default sitegen-сайт (с вариацией бренда
// через master_seed) — это логика provision, сюда не входит.

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/kambarro/xkit-panel/internal/httpx"
)

const (
	camoCustomDirSync  = "/var/www/camo-custom"
	camoDefaultDirSync = "/var/www/camo"
)

// camoSourceDir — каталог-источник camo на мастере: custom, если загружён,
// иначе default. Переиспользуется provision и sync-nodes.
func camoSourceDir() string {
	if _, err := os.Stat(filepath.Join(camoCustomDirSync, "index.html")); err == nil {
		return camoCustomDirSync
	}
	return camoDefaultDirSync
}

// pushCamoToNode копирует каталог-источник camo с мастера на ноду:
// tar → scp → распаковка в /var/www/camo с правами 0755/0644 + reload nginx.
// full=true означает custom (полная копия); вызывается и из provision, и из sync.
func (a *API) pushCamoToNode(host, srcDir string) error {
	key := nodeSSHKey()
	port := strconv.Itoa(a.SSHPort(host))
	// 1. tar источника во временный файл на мастере
	tmp, err := os.CreateTemp("", "camo-sync-*.tar.gz")
	if err != nil {
		return fmt.Errorf("create temp tar: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp tar: %w", err)
	}
	tar := exec.Command("tar", "-C", srcDir, "-czf", tmp.Name(), ".")
	if out, err := tar.CombinedOutput(); err != nil {
		return fmt.Errorf("tar camo source: %v: %s", err, out)
	}
	// 2. scp архива на ноду
	scpArgs := []string{"-i", key, "-P", port, "-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/var/lib/xkit-panel/known_hosts", "-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=15", tmp.Name(), "root@" + host + ":/tmp/camo-sync.tar.gz"}
	if out, err := exec.Command("scp", scpArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("scp camo archive: %v: %s", err, out)
	}
	// 3. распаковка + права + атомарная замена /var/www/camo + reload nginx
	remote := `rm -rf /var/www/camo-new && mkdir -p /var/www/camo-new && ` +
		`tar -C /var/www/camo-new -xzf /tmp/camo-sync.tar.gz && ` +
		`chmod 755 /var/www/camo-new && ` +
		`find /var/www/camo-new -type d -exec chmod 755 {} + 2>/dev/null; ` +
		`find /var/www/camo-new -type f -exec chmod 644 {} + 2>/dev/null; ` +
		`rm -rf /var/www/camo && mv /var/www/camo-new /var/www/camo && ` +
		`rm -f /tmp/camo-sync.tar.gz && ` +
		`(systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null || true) && ` +
		`echo CAMO_SYNC_OK`
	out, err := a.SSH(host, remote)
	if err != nil {
		return fmt.Errorf("extract on node: %v: %s", err, out)
	}
	return nil
}

// SyncCamoToNodes разливает camo-сайт мастера на все установленные ноды.
// При наличии custom-сайта — полная копия на каждую ноду; при отсутствии —
// noop (ноды используют собственный sitegen с вариацией бренда).
// Возвращает per-node результат для отчёта в UI.
func (a *API) SyncCamoToNodes() (synced bool, results []CamoSyncResult) {
	src := camoSourceDir()
	custom := src == camoCustomDirSync
	if !custom {
		return false, nil
	}
	for _, n := range a.allNodes() {
		if n.Host == "" || !n.Enabled || n.Health == "down" {
			continue
		}
		res := CamoSyncResult{Node: n.Name, Host: n.Host}
		if err := a.pushCamoToNode(n.Host, src); err != nil {
			res.Error = err.Error()
		} else {
			res.OK = true
		}
		results = append(results, res)
	}
	return true, results
}

// CamoSyncResult — результат синхронизации camo на одну ноду.
type CamoSyncResult struct {
	Node  string `json:"node"`
	Host  string `json:"host"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// SyncCamoNodesHandler — POST /api/camo/sync-nodes: разлить custom camo на ноды.
func (a *API) SyncCamoNodesHandler(w http.ResponseWriter, r *http.Request) {
	synced, results := a.SyncCamoToNodes()
	if !synced {
		httpx.WriteJSON(w, map[string]any{"ok": false, "reason": "custom сайт не загружен — ноды используют sitegen"})
		return
	}
	if len(results) == 0 {
		httpx.WriteJSON(w, map[string]any{"ok": false, "reason": "нет доступных нод для синхронизации (выключены или down)"})
		return
	}
	ok := 0
	for _, res := range results {
		if res.OK {
			ok++
		}
	}
	a.Store.AddEvent("camo", "sync", fmt.Sprintf("синхронизация custom-сайта на ноды: %d/%d успешно", ok, len(results)), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": ok == len(results), "synced": ok, "total": len(results), "results": results})
}
