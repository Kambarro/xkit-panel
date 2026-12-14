package bot

import (
	"context"
	"fmt"
)

// SetRulesSync — горячая пересборка per-user правил после смены пресета.
func (b *Bot) SetRulesSync(fn func(ctx context.Context, email string) error) {
	b.rulesSync = fn
}

// SetProvisionCreate — выдача runtime-доступа после создания клиента через бот
// (syncInboundUsers + AWG peer + PushAssignment). A-03: без этого хука бот
// создавал только строку в SQLite, не выдавая VLESS/Hysteria credentials.
func (b *Bot) SetProvisionCreate(fn func(ctx context.Context, email string) error) {
	b.provisionCreate = fn
}

// SetProvisionDelete — отзыв runtime-доступа при удалении через бот
// (RemoveUser из всех inbound + AWG RemovePeer + assignments + SyncRules). A-04.
func (b *Bot) SetProvisionDelete(fn func(ctx context.Context, email string) error) {
	b.provisionDelete = fn
}

func adsBlockLabel(level int) string {
	return []string{"выкл", "реклама", "реклама+трекеры"}[level]
}

func (b *Bot) clientAdsBlockMenu(ctx context.Context, chat int64) {
	email, _, _, ok := b.clientByChat(chat)
	if !ok {
		b.sendMessage(ctx, chat, "Подписка не найдена.", "")
		return
	}
	current, err := b.store.AdsBlockChecked(ctx, email)
	if err != nil {
		b.sendMessage(ctx, chat, "Не удалось прочитать уровень блокировки.", clientMenuKB())
		return
	}
	rows := make([][][2]string, 0, 4)
	for level := 0; level <= 2; level++ {
		mark := ""
		if level == current {
			mark = " ✓"
		}
		rows = append(rows, [][2]string{{fmt.Sprintf("🛡 %s%s", adsBlockLabel(level), mark), fmt.Sprintf("cl:ads:%d", level)}})
	}
	rows = append(rows, [][2]string{{"⬅️ Меню", "cl:menu"}})
	b.sendMessage(ctx, chat, "🛡 <b>Блокировка рекламы на сайтах</b>\n\n⚠️ Работает только в браузере: реклама и трекеры на сайтах. В YouTube и мобильных приложениях реклама не блокируется.\n\nВыберите пресет — правила применятся автоматически:", kb(rows))
}

func (b *Bot) clientAdsBlockSet(ctx context.Context, chat int64, level int) {
	email, _, _, ok := b.clientByChat(chat)
	if !ok {
		return
	}
	if level < 0 || level > 2 {
		b.sendMessage(ctx, chat, "⚠️ Неизвестный пресет блокировки.", clientMenuKB())
		return
	}
	if err := b.store.SetAdsBlock(email, level); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Не удалось сохранить настройку.", clientMenuKB())
		return
	}
	if b.rulesSync != nil {
		if err := b.rulesSync(ctx, email); err != nil {
			b.store.AddEvent("ads_block", "warn", fmt.Sprintf("%s: sync: %v", email, err), "{}")
		}
	}
	b.store.AddEvent("ads_block", "ok", fmt.Sprintf("%s (бот): пресет %d", email, level), "{}")
	b.sendMessage(ctx, chat, "✅ 🛡 Реклама: <b>"+adsBlockLabel(level)+"</b>. Обновите подписку в приложении.", clientMenuKB())
}
