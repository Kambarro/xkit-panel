package api

// node_expiry.go — расчёт срока действия ноды. Логика — в internal/nodesapi.

import (
	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

// nodeExpiry — YYYY-MM-DD приоритетнее expiry_days; пусто+0 = бессрочно.
func nodeExpiry(date string, days int) (int64, error) { return nodesapi.NodeExpiry(date, days) }
