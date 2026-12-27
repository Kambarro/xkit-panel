package bot

import (
	"context"
	"strings"
	"testing"
)

func TestMenuAdminFlow(t *testing.T) {
	b, w := setupMenu(t)
	ctx := t.Context()
	click := func(label string) {
		t.Helper()
		key := w.button(t, label)
		b.handleCallback(ctx, "test", 999, 999, key)
	}
	b.handleMessage(ctx, 999, "/menu")
	if !strings.Contains(b.lastText, "Проверенная копия") {
		t.Fatal("no overview")
	}
	click("Статистика")
	click("Доктор")
	if !strings.Contains(b.lastText, "Доктор недоступен") {
		t.Fatal("doctor not connected")
	}
	click("Ноды")
	if !strings.Contains(b.lastText, "Нод нет") {
		t.Fatal("empty nodes")
	}
	click("Главное меню")
	click("Пользователи")
	click("Найти")
	b.handleMessage(ctx, 999, "Sam")
	click("Sam")
	if !strings.Contains(b.lastKB, "qr:") {
		t.Fatal("missing user actions")
	}
	b.handleMessage(ctx, 999, "/adduser")
	b.handleMessage(ctx, 999, "/menu")
	if b.states[999] != nil {
		t.Fatal("input not cancelled")
	}
}

func TestMenuEmptySubscription(t *testing.T) {
	b, w := setupMenu(t)
	ctx := t.Context()
	b.SetControl(&Control{HasLinks: func(string, string, string, string) bool { return false }})
	b.SetProvisionCreate(func(context.Context, string) error { return nil })
	b.handleMessage(ctx, 999, "/adduser")
	b.handleMessage(ctx, 999, "Case")
	if strings.Contains(b.lastText, "https://") {
		t.Error("empty profile issued after creation")
	}
	b.handleMessage(ctx, 555, "/sub")
	if strings.Contains(b.lastText, "https://") {
		t.Error("client received empty profile")
	}
	b.subscriptionQR(ctx, 999, "client@example.org", false)
	if len(w.photo) > 0 {
		t.Error("empty QR")
	}
}
