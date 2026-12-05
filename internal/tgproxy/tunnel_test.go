package tgproxy

import "testing"

// Stop идемпотентен: двойной вызов (в т.ч. при повторном shutdown панели)
// не должен паниковать «close of closed channel».
func TestTunnelStopIdempotent(t *testing.T) {
	tr := NewTunnel("/nonexistent/key", func() []Node { return nil })
	tr.Stop()
	tr.Stop() // раньше здесь был panic
}

// SocksAddr/NodeHost безопасны до старта туннеля.
func TestTunnelEmptyState(t *testing.T) {
	tr := NewTunnel("/nonexistent/key", func() []Node { return nil })
	if tr.SocksAddr() != "" || tr.NodeHost() != "" {
		t.Fatalf("ожидалось пустое состояние, получили %q/%q", tr.SocksAddr(), tr.NodeHost())
	}
	tr.Stop()
}