package tgproxy

// a08_socks_guard_test.go — A-08 regression: Telegram-прокси не стартует
// без SOCKS-каскада (fail-closed — не палит IP мастера прямым выходом).
// Переписан под новый контракт Apply (R10): без mtEnabled/mtPort/mtSecret,
// с publicIP для public_addr=IP:443.

import (
	"testing"
)

// A-08: Apply с enabled=true и пустым socks → ErrNoSocksCascade, процесс не стартует.
func TestApplyRefusesEmptySocks(t *testing.T) {
	m := &Manager{}
	err := m.Apply("test.local", true, "dd0123456789abcdef0123456789abcdef",
		"slug", "", "websocket-lanes", "", "203.0.113.10")
	if err != ErrNoSocksCascade {
		t.Fatalf("Apply с пустым socks: err=%v, want ErrNoSocksCascade (fail-closed: direct выход отключён)", err)
	}
	if m.running {
		t.Fatal("Apply стартовал процесс без SOCKS (fail-closed нарушен — прямая утечка IP)")
	}
}

// A-08: Apply с enabled=false не требует SOCKS (выключение не палит IP).
func TestApplyDisableWithoutSocks(t *testing.T) {
	m := &Manager{}
	err := m.Apply("test.local", false, "", "", "", "", "", "")
	if err == ErrNoSocksCascade {
		t.Fatal("Apply disable с пустым socks вернул ErrNoSocksCascade — выключение не требует каскада")
	}
}

// A-08: поля Manager сохраняются при отказе SOCKS — RestartWithSocks поднимет позже.
func TestApplyPersistsSettingsOnSocksRefusal(t *testing.T) {
	m := &Manager{}
	_ = m.Apply("test.local", true, "dd0123456789abcdef0123456789abcdef",
		"myslug", "adtag", "websocket-lanes", "", "203.0.113.10")
	m.mu.Lock()
	domain, webE, webS, webSl, adTag, carrier, pubIP := m.domain, m.webEnabled, m.webSecret, m.webSlug, m.webAdTag, m.carrier, m.publicIP
	m.mu.Unlock()
	if domain != "test.local" || !webE || webS != "dd0123456789abcdef0123456789abcdef" ||
		webSl != "myslug" || adTag != "adtag" || carrier != "websocket-lanes" || pubIP != "203.0.113.10" {
		t.Errorf("settings не сохранены: domain=%q webE=%v secret=%q slug=%q adTag=%q carrier=%q pubIP=%q",
			domain, webE, webS, webSl, adTag, carrier, pubIP)
	}
}
