package api

import (
	"context"
	"database/sql"
	"errors"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// activeNodeMTU не меняет маршрут. Запущенный каскад перекрывает сохранённый Xray.
func (s *Server) activeNodeMTU(id string) (string, *awgCascade, error) {
	return s.activeNodeMTUContext(context.Background(), id)
}

func (s *Server) activeNodeMTUContext(ctx context.Context, id string) (string, *awgCascade, error) {
	var tr string
	var saved bool
	err := s.store.DB().QueryRowContext(ctx, `SELECT tunnel, EXISTS(
		SELECT 1 FROM awg_cascades WHERE node_id=nodes.id AND enabled=1
	) FROM nodes WHERE id=?`, id).Scan(&tr, &saved)
	if err == sql.ErrNoRows {
		return "", nil, err
	}
	if err != nil {
		return "", nil, errors.New("не удалось проверить транспорт ноды")
	}
	cascadesMu.Lock()
	c := cascades[id]
	cascadesMu.Unlock()
	if c != nil {
		if !c.mu.TryLock() {
			return "", nil, errors.New("каскад AWG занят, повторите попытку")
		}
		running := c.running
		c.mu.Unlock()
		if running {
			return "awg", c, nil
		}
	}
	if saved || tr == "awg" {
		return "", nil, errors.New("каскад AWG сохранён, но не запущен")
	}
	switch transport := canonicalTransport(tr); transport {
	case tunnel.TCPReality, tunnel.XHTTPReality, tunnel.WSTLS, tunnel.GRPCTLS:
		return string(transport), nil, nil
	case tunnel.Hysteria2:
		return "", nil, errors.New("Hysteria2 не поддерживает настройку MTU")
	default:
		return "", nil, errors.New("транспорт ноды не поддерживает настройку MTU")
	}
}
