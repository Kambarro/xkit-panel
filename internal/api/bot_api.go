package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/kambarro/xkit-panel/internal/bot"
	"github.com/kambarro/xkit-panel/internal/store"
)

// BotManager — управляет жизненным циклом Telegram-бота из API (меню в UI).
// УРОК XKIT (для не-технарей): бот добавляется через форму в настройках (токен+admin),
// без терминала. Токен хранится в settings, бот перезапускается при смене без рестарта панели.
type BotManager struct {
	control  *bot.Control
	configMu sync.Mutex
	mu       sync.Mutex
	bot      *bot.Bot
	cancel   context.CancelFunc
	store    *store.Store
	domain   string
	version  string
	// countryChange — горячее переназначение после смены страны кнопкой бота
	// (ctrl.PushAssignment из main.go). Пробрасывается в каждый новый bot.Bot.
	countryChange   func(ctx context.Context, email, country string) error
	rulesSync       func(ctx context.Context, email string, level int) error
	provisionCreate func(ctx context.Context, email string) error
	provisionDelete func(ctx context.Context, email string) error
}

func NewBotManager(st *store.Store, domain string) *BotManager {
	return &BotManager{store: st, domain: domain}
}

// SetVersion — версия панели для /server бота (inject из main.go).
func (m *BotManager) SetVersion(v string) {
	m.mu.Lock()
	m.version = v
	b := m.bot
	m.mu.Unlock()
	if b != nil {
		b.SetVersion(v)
	}
}

// SetCountryChange — колбэк горячего переназначения (🌍 Страна в клиентском меню).
func (m *BotManager) SetCountryChange(fn func(ctx context.Context, email, country string) error) {
	m.mu.Lock()
	m.countryChange = fn
	b := m.bot
	m.mu.Unlock()
	if b != nil {
		b.SetCountryChange(fn)
	}
}

// SetRulesSync — пересборка per-user правил после смены ad-block кнопкой бота.
func (m *BotManager) SetRulesSync(fn func(ctx context.Context, email string, level int) error) {
	m.mu.Lock()
	m.rulesSync = fn
	b := m.bot
	m.mu.Unlock()
	if b != nil {
		b.SetRulesSync(fn)
	}
}

// SetProvisionCreate — выдача runtime-доступа после создания клиента через бот.
// Пробрасывается в bot.Bot (A-03). nil = только SQLite-строка.
func (m *BotManager) SetProvisionCreate(fn func(ctx context.Context, email string) error) {
	m.mu.Lock()
	m.provisionCreate = fn
	b := m.bot
	m.mu.Unlock()
	if b != nil {
		b.SetProvisionCreate(fn)
	}
}

// SetProvisionDelete — отзыв runtime-доступа при удалении через бот (A-04).
func (m *BotManager) SetProvisionDelete(fn func(ctx context.Context, email string) error) {
	m.mu.Lock()
	m.provisionDelete = fn
	b := m.bot
	m.mu.Unlock()
	if b != nil {
		b.SetProvisionDelete(fn)
	}
}

// Start запускает бота если токен задан в settings (или env при первом старте).
func (m *BotManager) Start(ctx context.Context, envToken, envAdmin string) {
	token := m.store.GetSetting("tg_token", envToken)
	admin := m.store.GetSetting("tg_admin", envAdmin)
	m.Restart(ctx, token, admin)
}

// Restart — останавливает старого бота и запускает нового (если токен задан).
func (m *BotManager) Restart(ctx context.Context, token, admin string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.bot != nil {
		m.bot.Stop()
		m.bot = nil
	}
	if token == "" {
		return
	}
	adminID, _ := strconv.ParseInt(admin, 10, 64)
	b := bot.New(token, adminID, m.store, m.domain)
	b.SetVersion(m.version)
	b.SetControl(m.control)
	if m.countryChange != nil {
		b.SetCountryChange(m.countryChange)
	}
	if m.rulesSync != nil {
		b.SetRulesSync(m.rulesSync)
	}
	if m.provisionCreate != nil {
		b.SetProvisionCreate(m.provisionCreate)
	}
	if m.provisionDelete != nil {
		b.SetProvisionDelete(m.provisionDelete)
	}
	bctx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.bot = b
	b.Start(bctx)
}

// Running — запущен ли бот.
func (m *BotManager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bot != nil
}

// botCtx — долгоживущий контекст для жизненного цикла бота (server lifecycle), НЕ r.Context().
// УРОК (live 02.12.2026): перезапуск бота из UI передавал r.Context() — при завершении
// HTTP-запроса он отменяется, цикл поллинга ловит ctx.Done и выходит → бот молча умирает
// сразу после рестарта (в логах одна строка «poll: context canceled» и тишина).
func (s *Server) botCtx() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

// Transport — канал доставки TG (direct / tunnel + нода).
func (m *BotManager) Transport() (mode, node string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bot == nil {
		return "", ""
	}
	return m.bot.TransportStatus()
}

// SendFile — отправить файл через текущего бота (бэкапы). Ошибка если бот не запущен.
func (m *BotManager) SendFile(ctx context.Context, path string) error {
	m.mu.Lock()
	b := m.bot
	m.mu.Unlock()
	if b == nil {
		return fmt.Errorf("бот не запущен")
	}
	return b.SendFile(ctx, path)
}

// SendText — отправить текст произвольному chat (уведомления клиентам, P0 #3).
func (m *BotManager) SendText(ctx context.Context, chat int64, text string) error {
	m.mu.Lock()
	b := m.bot
	m.mu.Unlock()
	if b == nil {
		return fmt.Errorf("бот не запущен")
	}
	return b.SendText(ctx, chat, text)
}

// SendAdmin — уведомление админу (биллинг-алерты нод P1 #5). adminID из settings.
func (m *BotManager) SendAdmin(ctx context.Context, text string) error {
	adminStr := m.store.GetSetting("tg_admin", "0")
	adminID, _ := strconv.ParseInt(adminStr, 10, 64)
	if adminID <= 0 {
		return fmt.Errorf("admin не настроен")
	}
	return m.SendText(ctx, adminID, text)
}

// botStatus — GET /api/bot: статус бота + настроен ли токен (без раскрытия токена).
func (s *Server) botStatus(w http.ResponseWriter, r *http.Request) {
	token := s.store.GetSetting("tg_token", "")
	admin := s.store.GetSetting("tg_admin", "")
	configured := token != ""
	running := false
	if s.botMgr != nil {
		running = s.botMgr.Running()
	}
	// токен НЕ раскрываем полностью — только маска (последние 4 символа)
	masked := ""
	if configured && len(token) > 8 {
		masked = "…" + token[len(token)-4:]
	}
	trMode, trNode := "", ""
	if s.botMgr != nil {
		trMode, trNode = s.botMgr.Transport()
	}
	writeJSON(w, map[string]any{
		"configured":     configured,
		"running":        running,
		"admin":          admin,
		"token_mask":     masked,
		"transport":      trMode,
		"transport_node": trNode,
	})
}

// botRestart — POST /api/bot/restart: перезапустить бота с текущими настройками.
func (s *Server) botRestart(w http.ResponseWriter, r *http.Request) {
	if !s.requireOwnerSession(w, r) || !samePanelOrigin(w, r) {
		return
	}
	if s.botMgr == nil {
		http.Error(w, "бот не настроен", 400)
		return
	}
	s.botMgr.configMu.Lock()
	defer s.botMgr.configMu.Unlock()
	token := s.store.GetSetting("tg_token", "")
	admin := s.store.GetSetting("tg_admin", "0")
	if token == "" {
		http.Error(w, "бот не настроен (токен пуст)", 400)
		return
	}
	s.botMgr.Restart(s.botCtx(), token, admin)
	s.store.AddEvent("bot", "ok", "бот перезапущен", "{}")
	writeJSON(w, map[string]any{"ok": true})
}

// botConfigure — POST /api/bot: сохранить токен+admin, перезапустить бота.
// УРОК: валидация на границе доверия, ошибки не глушим.
func (s *Server) botConfigure(w http.ResponseWriter, r *http.Request) {
	if !s.requireOwnerJSON(w, r) {
		return
	}
	var body struct {
		Token string `json:"token"`
		Admin string `json:"admin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	body.Token = strings.TrimSpace(body.Token)
	body.Admin = strings.TrimSpace(body.Admin)
	if body.Token == "" {
		body.Admin = ""
	} else {
		if !validBotToken(body.Token) {
			http.Error(w, "Неверный формат токена Telegram", 400)
			return
		}
		if body.Admin != "" {
			id, err := strconv.ParseInt(body.Admin, 10, 64)
			if err != nil || id <= 0 || strconv.FormatInt(id, 10) != body.Admin {
				http.Error(w, "Укажите числовой Telegram ID владельца, не группы", 400)
				return
			}
		}
	}
	if s.botMgr != nil {
		s.botMgr.configMu.Lock()
		defer s.botMgr.configMu.Unlock()
	}
	if err := s.store.SaveTelegramSettings(body.Token, body.Admin); err != nil {
		http.Error(w, "Настройки Telegram не сохранены", 500)
		return
	}
	if s.botMgr != nil {
		s.botMgr.Restart(s.botCtx(), body.Token, body.Admin)
	}
	msg := "Настройки Telegram сохранены"
	if body.Token == "" {
		msg = "Telegram-бот отключён"
	}
	s.store.AddEvent("bot", "info", msg, "{}")
	writeJSON(w, map[string]any{"ok": true, "running": s.botMgr != nil && s.botMgr.Running()})
}

// validBotToken — формат Telegram bot token: <digits>:<alnum_- >.
func validBotToken(t string) bool {
	i := strings.Index(t, ":")
	if i < 5 || i > 20 {
		return false
	}
	id, secret := t[:i], t[i+1:]
	if len(secret) < 20 {
		return false
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return false
		}
	}
	for _, r := range secret {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
