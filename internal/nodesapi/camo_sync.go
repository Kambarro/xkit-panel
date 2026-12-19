package nodesapi

// camo_sync.go — синхронизация camo-сайта мастера на ноды.
// Инвариант кластера: мастер и ноды = ОДИН камуфляж. При наличии custom-сайта
// (/var/www/camo-custom) он копируется на ноду целиком (полная копия, без
// вариации — пользовательский HTML не имеет brand-плейсхолдеров для подмены).
// При отсутствии custom нода получает default sitegen-сайт (с вариацией бренда
// через master_seed) — это логика provision, сюда не входит.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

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
		if !camoDomainOK(n.Host) {
			res.Skipped = true
			res.Error = "для HTTPS нужен домен ноды"
		} else if _, err := a.nodeSite(context.Background(), n.ID, "publish"); err != nil {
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
	Node    string `json:"node"`
	Host    string `json:"host"`
	OK      bool   `json:"ok"`
	Skipped bool   `json:"skipped,omitempty"`
	Error   string `json:"error,omitempty"`
}

func camoSyncSummary(results []CamoSyncResult) (bool, int, int) {
	done, skip := 0, 0
	for _, row := range results {
		if row.Skipped {
			skip++
		} else if row.OK {
			done++
		}
	}
	return done > 0 && done+skip == len(results), done, skip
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
	ok, done, skipped := camoSyncSummary(results)
	a.Store.AddEvent("camo", "sync", fmt.Sprintf("синхронизация сайта: %d/%d успешно, пропущено: %d", done, len(results)-skipped, skipped), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": ok, "synced": done, "total": len(results) - skipped, "skipped": skipped, "results": results})
}
