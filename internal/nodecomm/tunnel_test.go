package nodecomm

import (
	"os/exec"
	"testing"
)

// Stop без старта и повторный Stop не должны паниковать/блокироваться.
func TestTunnelStopIdempotent(t *testing.T) {
	tr := NewTunnel("/nonexistent/key")
	tr.Stop()
	tr.Stop()
	if tr.SocksAddr() != "" || tr.Host() != "" {
		t.Fatalf("после Stop состояние должно быть пустым: %q/%q", tr.SocksAddr(), tr.Host())
	}
	if tr.Alive() {
		t.Fatal("после Stop Alive() должно быть false")
	}
}

// Start с несуществующим ключом обязан вернуть ошибку и не паниковать.
func TestTunnelStartMissingKey(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh недоступен в PATH:", err)
	}
	tr := NewTunnel("/nonexistent/key-" + t.Name())
	defer tr.Stop()
	if err := tr.Start("127.0.0.1"); err == nil {
		t.Fatal("ожидалась ошибка при несуществующем ключе")
	}
}