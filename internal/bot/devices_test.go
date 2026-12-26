package bot

import (
	"context"
	"strings"
	"testing"
)

// Создание через бот: имя без '@' + лимит устройств.
func TestCreateClientHWIDLimit(t *testing.T) {
	b, st := newTestBot(t, "")
	if err := b.createClient("ion", 30, 0, 2, "", ""); err != nil {
		t.Fatal(err)
	}
	var email string
	var lim int
	st.DB().QueryRow(`SELECT email, hwid_limit FROM clients WHERE name='ion'`).Scan(&email, &lim)
	if email != "ion@xkit.local" {
		t.Fatalf("email=%q, want ion@xkit.local", email)
	}
	if lim != 2 {
		t.Fatalf("hwid_limit=%d, want 2", lim)
	}
}

// Админ: список устройств и отвязка по индексу из состояния.
func TestAdminDevicesUnlink(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	st.RegisterDevice("a@b.c", "hwid-1", "Pixel", "android")
	st.RegisterDevice("a@b.c", "hwid-2", "iPhone", "ios")
	ctx := context.Background()
	b.adminDevices(ctx, 999, "a@b.c")
	b.mu.Lock()
	stt := b.states[999]
	b.mu.Unlock()
	if stt == nil || stt.Step != "devlist" || len(stt.Devices) != 2 {
		t.Fatalf("state=%+v", stt)
	}
	b.adminDeviceUnlink(ctx, 999, "0")
	if n := st.DeviceCount("a@b.c"); n != 1 {
		t.Fatalf("после отвязки devices=%d, want 1", n)
	}
}

// Клиент: удаление своего устройства — раз в сутки.
func TestClientDeviceUnlinkDaily(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	st.DB().Exec(`UPDATE clients SET tg_chat_id=555 WHERE email='a@b.c'`)
	st.RegisterDevice("a@b.c", "hwid-1", "Pixel", "android")
	ctx := context.Background()

	b.clientDevices(ctx, 555)
	b.mu.Lock()
	stt := b.states[555]
	b.mu.Unlock()
	if stt == nil || stt.Step != "clientdev" || len(stt.Devices) != 1 {
		t.Fatalf("state=%+v", stt)
	}
	b.clientUnlinkDevice(ctx, 555, "0")
	if n := st.DeviceCount("a@b.c"); n != 0 {
		t.Fatalf("после удаления devices=%d, want 0", n)
	}

	// второе устройство и повторное удаление в тот же день — отказ
	st.RegisterDevice("a@b.c", "hwid-2", "Pixel2", "android")
	b.clientDevices(ctx, 555)
	b.clientUnlinkDevice(ctx, 555, "0")
	if n := st.DeviceCount("a@b.c"); n != 1 {
		t.Fatalf("суточный лимит не сработал: devices=%d, want 1", n)
	}
}

// Самообслуживание в чате не шире публичной страницы подписки.
func TestClientMenuDevicesAndAdsNote(t *testing.T) {
	if strings.Contains(clientMenuKB(), "cl:dev") || !strings.Contains(clientMenuKB(), "cl:qr") {
		t.Fatal("в меню нужен QR подписки, но не операции с устройствами")
	}
	if !strings.Contains(clientMenuKB(), "cl:ads") {
		t.Fatal("нет кнопки рекламы")
	}
}
