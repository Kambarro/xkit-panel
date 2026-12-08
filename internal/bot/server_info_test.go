package bot

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

// newServerInfoBot — бот на временной БД без сети (token пустой → polling не стартует).
func newServerInfoBot(t *testing.T, domain, version string) *Bot {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	b := New("", 1, st, domain)
	b.SetVersion(version)
	return b
}

// TestServerInfoTextContainsSSHCommand — сводка содержит команду ssh -p <port>
// с доменом, версию панели и все поля.
func TestServerInfoTextContainsSSHCommand(t *testing.T) {
	origFetch := systemapi.FetchPublicIP
	systemapi.FetchPublicIP = func() string { return "203.0.113.7" }
	defer func() { systemapi.FetchPublicIP = origFetch }()

	b := newServerInfoBot(t, "vpn.example.com", "1.7.7-test")
	b.store.SetSetting("ssh_port", "22222")

	txt := b.serverInfoText()
	if !strings.Contains(txt, "ssh -p 22222 root@vpn.example.com") {
		t.Errorf("нет ssh-команды с портом: %q", txt)
	}
	if !strings.Contains(txt, "Версия панели: 1.7.7-test") {
		t.Errorf("нет версии панели: %q", txt)
	}
	if !strings.Contains(txt, "IP: 203.0.113.7") {
		t.Errorf("нет public IP: %q", txt)
	}
	if !strings.Contains(txt, "Домен: vpn.example.com") {
		t.Errorf("нет домена: %q", txt)
	}
	for _, k := range []string{"ОС:", "Ядро:", "Установлена:"} {
		if !strings.Contains(txt, k) {
			t.Errorf("нет поля %q в сводке: %q", k, txt)
		}
	}
}

// TestServerInfoTextDefaultsTo22 — без settings/файла → «22 (по умолчанию)».
func TestServerInfoTextDefaultsTo22(t *testing.T) {
	origFetch := systemapi.FetchPublicIP
	systemapi.FetchPublicIP = func() string { return "" }
	defer func() { systemapi.FetchPublicIP = origFetch }()

	b := newServerInfoBot(t, "host.test", "")
	txt := b.serverInfoText()
	if !strings.Contains(txt, "ssh -p 22 (по умолчанию) root@host.test") {
		t.Errorf("нет дефолтного 22: %q", txt)
	}
}

// TestServerInfoTextUsesSettingsIP — IP из settings приоритетнее сети.
func TestServerInfoTextUsesSettingsIP(t *testing.T) {
	called := false
	origFetch := systemapi.FetchPublicIP
	systemapi.FetchPublicIP = func() string { called = true; return "SHOULD-NOT-USE" }
	defer func() { systemapi.FetchPublicIP = origFetch }()

	b := newServerInfoBot(t, "d.test", "v")
	b.store.SetSetting("public_ip", "198.51.100.9")
	txt := b.serverInfoText()
	if called {
		t.Errorf("FetchPublicIP вызвался при наличии settings public_ip")
	}
	if !strings.Contains(txt, "IP: 198.51.100.9") {
		t.Errorf("IP не из settings: %q", txt)
	}
}
