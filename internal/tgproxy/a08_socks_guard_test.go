package tgproxy

// A-08 regression: Telegram-прокси не стартует без SOCKS-каскада (direct-fallback
// отключён — не палит IP мастера). Apply с пустым socks возвращает ErrNoSocksCascade.

import (
	"testing"
)

// A-08: Apply с enabled=true и пустым socks → ErrNoSocksCascade, процесс не стартует.
func TestApplyRefusesEmptySocks(t *testing.T) {
	m := &Manager{}
	err := m.Apply("test.local", true, 8449, "ee-secret", false, "", "", "")
	if err != ErrNoSocksCascade {
		t.Fatalf("Apply с пустым socks: err=%v, want ErrNoSocksCascade (A-08: direct-fallback отключён)", err)
	}
	if m.running {
		t.Fatal("Apply стартовал процесс без SOCKS (A-08 не исправлен — direct утечка IP)")
	}
}

// A-08: Apply с enabled=false не требует SOCKS (выключение не палит IP).
func TestApplyDisableWithoutSocks(t *testing.T) {
	m := &Manager{}
	// выключение при пустом socks — допустимо (нечего скрывать при stop).
	// Apply вернёт ошибку mtg-multi не установлен (нет бинаря в тесте), но НЕ ErrNoSocksCascade.
	err := m.Apply("test.local", false, 0, "", false, "", "", "")
	if err == ErrNoSocksCascade {
		t.Fatal("Apply disable с пустым socks вернул ErrNoSocksCascade — выключение не требует каскада")
	}
}

// A-08: поля Manager сохраняются при отказе — OnSwitch поднимет процесс позже.
func TestApplyPersistsSettingsOnSocksRefusal(t *testing.T) {
	m := &Manager{}
	_ = m.Apply("test.local", true, 8449, "ee-secret", true, "websecret", "slug", "")
	// поля сохранены → RestartWithSocks(socks) стартует когда каскад готов.
	m.mu.Lock()
	mtE, webE, mtP, mtS := m.mtEnabled, m.webEnabled, m.mtPort, m.mtSecret
	webS, webSl := m.webSecret, m.webSlug
	m.mu.Unlock()
	if !mtE || mtP != 8449 || mtS != "ee-secret" {
		t.Errorf("mt settings не сохранены: mtE=%v port=%d secret=%q", mtE, mtP, mtS)
	}
	if !webE || webS != "websecret" || webSl != "slug" {
		t.Errorf("web settings не сохранены: webE=%v secret=%q slug=%q", webE, webS, webSl)
	}
}
