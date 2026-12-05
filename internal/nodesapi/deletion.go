package nodesapi

// deletion.go — удаление ноды из панели и outbound мастера (шаг 2.7, шаг C1):
// снятие назначений с переназначением клиентов, очистка node-owned строк,
// удаление записи, outbound мастера и пересборка правил (соло-минимум при 0 нод).
// Плюс генератор уникального ID ноды (A-09) и разбор вывода x25519.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
)

func (a *API) AddMasterOutbound(nodeID string, tp tunnel.Params) error {
	if err := a.ReplaceMasterOutbound(nodeID, tp); err != nil {
		a.Store.AddEvent("node_provision", "error", fmt.Sprintf("outbound %s: %v", nodeID, err), "{}")
		return err
	}
	a.Store.AddEvent("node_provision", "ok", fmt.Sprintf("outbound %s (%s) добавлен на мастер", nodeID, tp.Transport), "{}")
	return nil
}

func (a *API) DeleteNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("id")
	if nodeID == "" {
		var body struct {
			ID string `json:"id"`
		}
		if json.NewDecoder(r.Body).Decode(&body) == nil {
			nodeID = body.ID
		}
	}
	if nodeID == "" {
		http.Error(w, "id required", 400)
		return
	}
	var exists int
	if err := a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=?`, nodeID).Scan(&exists); err != nil || exists == 0 {
		http.Error(w, "node not found", 404)
		return
	}
	// Сначала читаем полный набор и проверяем Xray до любых мутаций: при недоступном
	// ядре нельзя снять назначения/выключить ноду и оставить клиентов в полусостоянии.
	affected, err := a.Store.AssignmentsByNode(nodeID)
	if err != nil {
		http.Error(w, "read node assignments: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if len(affected) > 0 && (a.XrayAvailable == nil || !a.XrayAvailable() || a.pushAssignmentFn == nil) {
		http.Error(w, "xray/controller unavailable; node with assignments was not deleted", http.StatusServiceUnavailable)
		return
	}
	// AUDIT-2: выключаем ноду до выбора replacement; PickNode её уже не увидит.
	if _, err := a.Store.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id=?`, nodeID); err != nil {
		http.Error(w, "disable node: "+err.Error(), http.StatusInternalServerError)
		return
	}
	directFallbacks := make([]store.Assignment, 0)
	rollbackDelete := func() error {
		var rollbackErrs []error
		if _, err := a.Store.DB().Exec(`UPDATE nodes SET enabled=1 WHERE id=?`, nodeID); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("restore node enabled: %w", err))
		}
		for _, asg := range directFallbacks {
			if err := a.Store.SetAssignment(asg); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore assignment %s/%s: %w", asg.Email, asg.Country, err))
			}
		}
		return errors.Join(rollbackErrs...)
	}
	moved := 0
	for _, asg := range affected {
		if err := a.pushAssignmentFn(r.Context(), asg.Email, asg.Country); err != nil {
			if errors.Is(err, balancer.ErrNoAliveNode) {
				// Штатный solo/direct fallback: удаляем только старое назначение.
				if _, deleteErr := a.Store.DB().Exec(`DELETE FROM assignments WHERE email=? AND country=? AND node_id=?`, asg.Email, asg.Country, nodeID); deleteErr != nil {
					rollbackErr := rollbackDelete()
					msg := "clear assignment for direct fallback: " + deleteErr.Error()
					if rollbackErr != nil {
						msg += "; rollback incomplete: " + rollbackErr.Error()
					}
					http.Error(w, msg, http.StatusInternalServerError)
					return
				}
				directFallbacks = append(directFallbacks, asg)
				a.Store.AddEvent("node_delete", "warn", fmt.Sprintf("клиент %s: нет живой ноды для %s → direct с мастера", asg.Email, asg.Country), "{}")
				continue
			}
			rollbackErr := rollbackDelete()
			msg := "reassign client " + asg.Email + ": " + err.Error()
			if rollbackErr != nil {
				msg += "; rollback incomplete: " + rollbackErr.Error()
			}
			http.Error(w, msg, http.StatusBadGateway)
			return
		}
		moved++
	}
	// Очищаем FK-зависимые строки и удаляем ноду одной транзакцией: ошибка DELETE
	// не должна оставить ноду выключенной с потерянными samples/notifications.
	tx, err := a.Store.DB().BeginTx(r.Context(), nil)
	if err != nil {
		rollbackErr := rollbackDelete()
		msg := "begin node delete: " + err.Error()
		if rollbackErr != nil {
			msg += "; rollback incomplete: " + rollbackErr.Error()
		}
		http.Error(w, msg, http.StatusInternalServerError)
		return
	}
	for _, cleanup := range []struct{ query, arg string }{
		{`DELETE FROM node_samples WHERE node_id=?`, nodeID},
		{`DELETE FROM node_notifications WHERE node_key=?`, "node:" + nodeID},
		{`DELETE FROM awg_cascades WHERE node_id=?`, nodeID},
	} {
		if _, err := tx.ExecContext(r.Context(), cleanup.query, cleanup.arg); err != nil {
			_ = tx.Rollback()
			rollbackErr := rollbackDelete()
			msg := "cleanup node: " + err.Error()
			if rollbackErr != nil {
				msg += "; rollback incomplete: " + rollbackErr.Error()
			}
			http.Error(w, msg, http.StatusInternalServerError)
			return
		}
	}
	res, err := tx.ExecContext(r.Context(), `DELETE FROM nodes WHERE id=?`, nodeID)
	if err != nil {
		_ = tx.Rollback()
		a.Store.AddEvent("node_delete", "error", fmt.Sprintf("DELETE nodes %s: %v", nodeID, err), "{}")
		rollbackErr := rollbackDelete()
		msg := "delete node: " + err.Error()
		if rollbackErr != nil {
			msg += "; rollback incomplete: " + rollbackErr.Error()
		}
		http.Error(w, msg, http.StatusInternalServerError)
		return
	}
	deleted, err := res.RowsAffected()
	if err != nil || deleted == 0 {
		_ = tx.Rollback()
		rollbackErr := rollbackDelete()
		msg := "delete node: node disappeared before commit"
		if err != nil {
			msg = "delete node: " + err.Error()
		}
		if rollbackErr != nil {
			msg += "; rollback incomplete: " + rollbackErr.Error()
		}
		http.Error(w, msg, http.StatusConflict)
		return
	}
	if err := tx.Commit(); err != nil {
		rollbackErr := rollbackDelete()
		msg := "commit node delete: " + err.Error()
		if rollbackErr != nil {
			msg += "; rollback incomplete: " + rollbackErr.Error()
		}
		http.Error(w, msg, http.StatusInternalServerError)
		return
	}
	if a.StopAWGPersist != nil {
		a.StopAWGPersist(nodeID)
	}
	a.Store.DeleteTrafficTotal("node", nodeID)
	a.RemoveMasterOutbound(nodeID)
	// 4) пересобрать коды стран и правила (соло-минимум если нод не осталось)
	if a.ctrlC() != nil {
		a.ctrlC().SyncRulesNow(r.Context())
	}
	var left int
	a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&left)
	a.Store.AddEvent("node_delete", "ok", fmt.Sprintf("нода %s удалена из панели (клиентов перенесено: %d, нод осталось: %d)", nodeID, moved, left), fmt.Sprintf(`{"node":%q}`, nodeID))
	httpx.WriteJSON(w, map[string]any{"ok": true, "deleted": nodeID, "clients_moved": moved, "nodes_left": left, "solo": left == 0})
}

func (a *API) RemoveMasterOutbound(nodeID string) {
	if a.RewriteMasterOutbound == nil {
		// в тестах без wiring — пропускаем (master config не записывается)
		return
	}
	if err := a.RewriteMasterOutbound(nodeID, nil); err != nil {
		a.Store.AddEvent("node_delete", "error", fmt.Sprintf("нода %s: master config не записан: %v", nodeID, err), "{}")
		return
	}
	a.Store.AddEvent("node_delete", "ok", fmt.Sprintf("outbound %s убран с мастера", nodeID), "{}")
}

// generateUniqueNodeID — A-09: crypto-random suffix + проверка коллизии через
// NodeExists. Прежний ID `node-<country>-<unix%10000>` сталкивался у двух нод
// одной страны в одну секунду (и повторялся каждые 10000с), а UpsertNode
// молча перезаписывал host/tunnel metadata первой. Случайный 8-байтный суффикс
// (16 hex-символов) + цикл с проверкой дают пренебрежимо малую вероятность
// коллизии и явную ошибку вместо перезаписи.
func GenerateUniqueNodeID(st *store.Store, countryLower string) (string, error) {
	if countryLower == "" {
		countryLower = "node"
	}
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("node-%s-%s", countryLower, util.RandomHex(8))
		exists, err := st.NodeExists(id)
		if err != nil {
			return "", fmt.Errorf("проверка ID ноды: %w", err)
		}
		if !exists {
			return id, nil
		}
	}
	return "", fmt.Errorf("не удалось сгенерировать уникальный ID за 8 попыток")
}

func ParseX25519(out string) (priv, pub string) {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "PrivateKey:") {
			priv = strings.TrimSpace(strings.TrimPrefix(line, "PrivateKey:"))
		}
		if strings.HasPrefix(line, "Password") || strings.HasPrefix(line, "PublicKey:") {
			pub = strings.TrimSpace(line[strings.Index(line, ":")+1:])
		}
	}
	return
}
