// Package bot — Telegram-бот XKIT Panel (альтернативный пульт без терминала).
// УРОКИ main XKIT (references/xkit-panel-lessons.md), чтобы баги НЕ повторились:
//  1. Crash-loop кнопок: каждый обработчик callback обёрнут в recover() — одна плохая
//     кнопка не роняет весь бот-процесс (systemd restart-loop = тот же симптом что
//     _rest unbound в main). Парсинг callback_data защитный (SplitN + проверка len).
//  2. Куча сообщений подписки: ОДНО HTML-сообщение, каждая ссылка в <pre> блоке
//     (Telegram даёт кнопку «копировать» на каждый блок — чистый URL).
//  3. При создании достаточно имени. Параметры подписки совпадают с панелью.
//  4. Молчаливые ошибки: ошибка создания → понятный текст пользователю, не «создан».
package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/logx"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Bot — Telegram-бот панели. Long-polling getUpdates, inline-меню.
type Bot struct {
	control        *Control
	controlMu      sync.Mutex
	operation      *controlJob
	overviewHealth func() (int64, string)
	token          string
	adminID        int64 // разрешённый админ (chat id)
	store          *store.Store
	domain         string
	version        string
	cancel         context.CancelFunc
	tr             *transport // direct / SSH-туннель через ноду (авто)

	mu     sync.Mutex
	menus  map[int64]menuFrame
	states map[int64]*addState // пошаговый мастер создания (chat → state)
	offset int64
	stopCh chan struct{}
	wg     sync.WaitGroup

	// test-only: captures last sendMessage text + keyboard for assertions.
	lastText string
	lastKB   string

	// countryChange — горячее переназначение после смены страны клиентом (🌍).
	// Ставится из BotManager (ctrl.PushAssignment). nil = только запись в БД.
	countryChange func(ctx context.Context, email, country string) error
	rulesSync     func(ctx context.Context, email string, level int) error
	// A-03/A-04: provisioning runtime-доступа (создание/отзыв) — тот же
	// application-service, что у API. nil = только SQLite-строка (legacy-деградация).
	provisionCreate func(ctx context.Context, email string) error
	provisionDelete func(ctx context.Context, email string) error
}

// addState — состояние мастера создания пользователя (шаги email→days→gb)
// и ввода числа дней для аренды (Step=rent_days, RentTarget: node:<id> | master).
type addState struct {
	renewal    clientRef
	Step       string // email / country / days / gb / hwid / note / rent_days / devlist / client_*
	Email      string
	Days       int
	Country    string // выбранная страна при создании (если есть ноды)
	RentTarget string
	Devices    []string // hwid-список для отвязки по индексу
	Note       string   // комментарий при создании (пусто = без комментария)
	Hwid       int      // лимит устройств (0 = безлимит)
}

// New создаёт бота. token пуст → бот не запускается (опционален).
func New(token string, adminID int64, st *store.Store, domain string) *Bot {
	b := &Bot{
		token:   token,
		adminID: adminID,
		store:   st,
		domain:  domain,
		states:  make(map[int64]*addState),
		stopCh:  make(chan struct{}),
	}
	b.tr = newTransport(st, token, func(ctx context.Context) ([]tunnelNode, error) {
		ns, err := st.AllNodesFullContext(ctx)
		if err != nil {
			return nil, err
		}
		// Keep bot priority independent of UI grouping by country.
		sort.SliceStable(ns, func(i, j int) bool { return ns[i].Priority < ns[j].Priority })
		var out []tunnelNode
		for _, n := range ns {
			if n.Enabled && !n.Billing.Limited() && n.Health != "provisioning" && n.Host != "" && n.SSHPort > 0 && n.SSHPort <= 65535 {
				out = append(out, tunnelNode{ID: n.ID, Host: n.Host, Port: n.SSHPort})
			}
		}
		return out, nil
	})
	return b
}

// SetVersion — версия панели для /server (inject из BotManager).
func (b *Bot) SetVersion(v string) { b.version = v }

// Start запускает polling-цикл (если токен задан).
func (b *Bot) Start(ctx context.Context) {
	if b.token == "" {
		logx.Component("bot").Warn("токен не задан — бот не запущен")
		return
	}
	ctx, b.cancel = context.WithCancel(ctx)
	ready := b.tr.start(ctx)
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		select {
		case <-ctx.Done():
			return
		case <-ready:
		}
		b.wg.Go(func() { b.setCommands(ctx) })
		b.loop(ctx)
	}()
	logx.Component("bot").Info("Telegram-бот запущен")
}

// Only the configured admin chat gets a command list. Linked clients keep
// the existing inline keyboard and slash handlers without advertising them.
func (b *Bot) setCommands(ctx context.Context) {
	adminCmds := `[{"command":"menu","description":"Меню"},{"command":"status","description":"Статус панели"},{"command":"server","description":"О сервере"},{"command":"users","description":"Пользователи"},{"command":"nodes","description":"Ноды"},{"command":"expiry","description":"Сроки аренды"}]`
	// Удаляем прежние общие команды на стороне Telegram, а не только в памяти.
	for _, scope := range []string{"default", "all_private_chats", "all_group_chats", "all_chat_administrators"} {
		sc := fmt.Sprintf(`{"type":"%s"}`, scope)
		for attempt := 1; attempt <= 5; attempt++ {
			if _, err := b.api(ctx, "deleteMyCommands", url.Values{"scope": {sc}}); err == nil {
				break
			}
			if attempt == 5 {
				logx.Component("bot").Warn("Не удалось удалить общие команды Telegram", "scope", scope)
				break
			}
			select {
			case <-b.stopCh:
				return
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}
	if b.adminID <= 0 {
		return
	}
	sc := fmt.Sprintf(`{"type":"chat","chat_id":%d}`, b.adminID)
	if _, err := b.api(ctx, "setMyCommands", url.Values{"commands": {adminCmds}, "scope": {sc}}); err != nil {
		logx.Component("bot").Warn("Не удалось обновить команды администратора")
	}
}

func (b *Bot) Stop() {
	close(b.stopCh)
	if b.cancel != nil {
		b.cancel()
	}
	b.wg.Wait()
	if b.tr != nil {
		b.tr.stop()
	}
}

// TransportStatus — текущий канал доставки (direct / tunnel + нода). Для UI/статуса.
func (b *Bot) TransportStatus() (mode, node string) {
	if b.tr == nil {
		return "direct", ""
	}
	return b.tr.status()
}

func (b *Bot) loop(ctx context.Context) {
	for {
		select {
		case <-b.stopCh:
			return
		case <-ctx.Done():
			return
		default:
		}
		if err := b.pollOnce(ctx); err != nil {
			// УРОК: не паниковать при сбое сети — пауза и повтор (не crash-loop).
			logx.Component("bot").Warn("poll", "err", err)
			select {
			case <-b.stopCh:
				return
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}
}

// --- Telegram API ---

func (b *Bot) api(ctx context.Context, method string, params url.Values) (json.RawMessage, error) {
	u := fmt.Sprintf("https://api.telegram.org/bot%s/%s", b.token, method)
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !b.deliveryAllowed(ctx) {
		return nil, fmt.Errorf("подписка недоступна")
	}
	resp, err := b.tr.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Desc   string          `json:"description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	if !r.OK {
		return nil, fmt.Errorf("telegram %s: %s", method, strings.ReplaceAll(r.Desc, b.token, "***"))
	}
	return r.Result, nil
}

func (b *Bot) pollOnce(ctx context.Context) error {
	params := url.Values{}
	params.Set("offset", strconv.FormatInt(b.offset+1, 10))
	params.Set("timeout", "25")
	params.Set("allowed_updates", `["message","callback_query"]`)
	res, err := b.api(ctx, "getUpdates", params)
	if err != nil {
		return err
	}
	var updates []struct {
		UpdateID      int64            `json:"update_id"`
		Message       *telegramMessage `json:"message"`
		CallbackQuery *struct {
			ID      string          `json:"id"`
			From    telegramPeer    `json:"from"`
			Message telegramMessage `json:"message"`
			Data    string          `json:"data"`
		} `json:"callback_query"`
	}
	if err := json.Unmarshal(res, &updates); err != nil {
		return err
	}
	for _, up := range updates {
		if up.UpdateID <= b.offset {
			continue
		}
		b.offset = up.UpdateID
		if cb := up.CallbackQuery; cb != nil {
			if !cb.Message.Chat.private(cb.From.ID) || cb.Message.ID <= 0 {
				continue
			}
			b.handleCallback(context.WithValue(ctx, editTarget{}, cb.Message.ID), cb.ID, cb.From.ID, cb.Message.Chat.ID, cb.Data)
		} else if m := up.Message; m != nil && m.Chat.private(m.From.ID) && m.Text != "" {
			b.handleMessage(ctx, m.Chat.ID, m.Text)
		}
	}
	return nil
}

// SendText — публичная отправка текста произвольному chat (уведомления клиентам, P0 #3).
// УРОК: ошибка возвращается (не глушится). HTML parse_mode.
func (b *Bot) SendText(ctx context.Context, chat int64, text string) error {
	if chat <= 0 {
		return fmt.Errorf("нужен личный чат")
	}
	if b.token == "" {
		return fmt.Errorf("бот не настроен")
	}
	params := url.Values{}
	params.Set("chat_id", strconv.FormatInt(chat, 10))
	params.Set("text", text)
	params.Set("parse_mode", "HTML")
	params.Set("disable_web_page_preview", "true")
	if _, err := b.api(ctx, "sendMessage", params); err != nil {
		return fmt.Errorf("не удалось отправить уведомление Telegram")
	}
	return nil
}

func (b *Bot) answerCallback(ctx context.Context, cbID string, stale bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	params := url.Values{"callback_query_id": {cbID}}
	if stale {
		params.Set("text", "Это меню устарело. Откройте /menu.")
	}
	_, _ = b.api(ctx, "answerCallbackQuery", params)
}

// SendFile — отправка файла админу в Telegram (бэкапы). УРОК: ошибка возвращается.
func (b *Bot) SendFile(ctx context.Context, path string) error {
	if b.token == "" || b.adminID <= 0 {
		return fmt.Errorf("бот не настроен")
	}
	if b.store == nil || !b.owner(b.adminID) {
		return fmt.Errorf("получатель копии недоступен")
	}
	if recipient, confirmed := b.store.BackupRecipient(); !confirmed || recipient != strconv.FormatInt(b.adminID, 10) {
		return fmt.Errorf("получатель копии изменился")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return b.sendAttachment(ctx, b.adminID, "document", filepath.Base(path), "💾 Бэкап XKIT Panel "+time.Now().Format("02.01.2006 15:04"), f)
}
func (b *Bot) sendAttachment(ctx context.Context, chat int64, kind, filename, caption string, f io.Reader) error {
	if chat <= 0 {
		return fmt.Errorf("нужен личный чат")
	}
	method := "sendDocument"
	if kind == "photo" {
		method = "sendPhoto"
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("chat_id", strconv.FormatInt(chat, 10)); err != nil {
		return err
	}
	if err := mw.WriteField("caption", caption); err != nil {
		return err
	}
	fw, err := mw.CreateFormFile(kind, filename)
	if err != nil {
		return err
	}
	if _, err := io.Copy(fw, f); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	u := fmt.Sprintf("https://api.telegram.org/bot%s/%s", b.token, method)
	req, err := http.NewRequestWithContext(ctx, "POST", u, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if !b.deliveryAllowed(ctx) {
		return fmt.Errorf("подписка недоступна")
	}
	resp, err := b.tr.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var r struct {
		OK   bool   `json:"ok"`
		Desc string `json:"description"`
	}
	if derr := json.NewDecoder(resp.Body).Decode(&r); derr != nil {
		return fmt.Errorf("telegram %s: decode: %w", method, derr)
	}
	if !r.OK {
		return fmt.Errorf("telegram %s: %s", method, strings.ReplaceAll(r.Desc, b.token, "***"))
	}
	return nil
}

// --- клавиатуры ---

func kb(rows [][][2]string) string {
	var out [][]menuButton
	for _, row := range rows {
		var r []menuButton
		for _, c := range row {
			r = append(r, menuButton{Text: c[0], Data: c[1]})
		}
		out = append(out, r)
	}
	j, _ := json.Marshal(map[string]any{"inline_keyboard": out})
	return string(j)
}

func mainMenu() string {
	return kb([][][2]string{
		{{"👥 Пользователи", "m:users"}, {"🖥 Ноды", "m:nodes"}},
		{{"📊 Статистика", "m:status"}, {"🩺 Доктор", "m:doctor"}},
		{{"↻ Обновить", "m:main"}},
	})
}

// --- обработчики (УРОК: recover от panic, защитный парсинг) ---

func (b *Bot) handleCallback(ctx context.Context, cbID string, fromID, chat int64, data string) {
	if chat <= 0 || fromID != chat {
		return
	}
	data, frame := b.takeAction(chat, data)
	if data == "" && !b.owner(chat) && !b.isLinkedClient(chat) {
		return
	}
	b.answerCallback(ctx, cbID, data == "")
	if ctx.Err() != nil || data == "" {
		return
	}
	// Не записываем данные кнопок и Telegram ID в журнал.
	logx.Component("bot").Debug("callback received")
	// клиентские кнопки (cl:*) — для привязанных клиентов (P0 #4), не только админ.
	if strings.HasPrefix(data, "cl:") {
		defer func() {
			if r := recover(); r != nil {
				logx.Component("bot").Error("panic в callback клиента")
			}
		}()
		ctx = context.WithValue(ctx, clientTarget{}, frame.linked)
		cl := b.linkedClient(chat)
		if cl == nil || !matchesTarget(ctx, *cl) {
			return
		}
		rest := strings.TrimPrefix(data, "cl:")
		switch {
		case rest == "status" || rest == "menu":
			b.clientStatus(ctx, chat)
		case rest == "sub":
			b.clientSub(ctx, chat)
		case rest == "help":
			b.clientHelp(ctx, chat)
		case rest == "country":
			b.clientCountryMenu(ctx, chat)
		case rest == "ads":
			b.clientAdsBlockMenu(ctx, chat)
		case rest == "qr":
			b.subscriptionQR(ctx, chat, cl.Email, true)
		case strings.HasPrefix(rest, "cc:"):
			b.clientCountrySet(ctx, chat, strings.TrimPrefix(rest, "cc:"))
		case strings.HasPrefix(rest, "ads:"):
			level, err := strconv.Atoi(strings.TrimPrefix(rest, "ads:"))
			if err == nil {
				b.clientAdsBlockSet(ctx, chat, level)
			}
		}
		return
	}
	if !b.owner(chat) {
		return // не админ — молча
	}
	// УРОК XKIT (crash-loop): recover чтобы одна плохая кнопка не роняла бот.
	defer func() {
		if r := recover(); r != nil {
			logx.Component("bot").Error("panic в callback")
			b.sendMessage(ctx, chat, "⚠️ Внутренняя ошибка кнопки. Попробуйте /menu.", mainMenu())
		}
	}()
	// защитный парсинг: prefix:rest
	prefix, rest := splitCallback(data)
	switch prefix {
	case "u", "sub", "qr", "i", "e", "ei", "ed":
		email := rest
		if prefix == "ed" {
			email, _ = splitCallback(rest)
		}
		ref, ok := frame.shown[email]
		if !ok {
			return
		}
		ctx = context.WithValue(ctx, clientTarget{}, ref)
	}
	switch prefix {
	case "m":
		b.handleMenu(ctx, chat, rest)
	case "u":
		b.userCard(ctx, chat, rest)
	case "ul":
		page := atoiSafe(rest)
		b.usersListPage(ctx, chat, page)
	case "sub":
		b.userSubscription(ctx, chat, rest)
	case "qr":
		b.subscriptionQR(ctx, chat, rest, false)
	case "au":
		b.handleAddUser(ctx, chat, rest)
	case "op":
		b.controlMenu(ctx, chat, rest)
	case "quick":
		b.quickAction(ctx, chat, rest)
	case "e":
		b.clientExpiryMenu(ctx, chat, rest)
	case "ed":
		em, d := splitCallback(rest)
		b.clientExpirySet(ctx, chat, em, d)
	case "q":
		b.clientQuotaMenu(ctx, chat, rest)
	case "qd":
		em, g := splitCallback(rest)
		b.clientQuotaSet(ctx, chat, em, g)
	case "i":
		b.inviteToBot(ctx, chat, rest)
	case "un":
		b.unlinkTG(ctx, chat, rest)
	case "nx":
		b.nodeExpiryCardOrList(ctx, chat, rest)
	case "mx":
		b.masterExpiryCard(ctx, chat)
	case "me":
		b.masterExpirySet(ctx, chat, rest)
	case "dvc":
		b.adminDevices(ctx, chat, rest)
	case "dv":
		b.adminDeviceUnlink(ctx, chat, rest)
	case "dvl":
		b.adminDevices(ctx, chat, rest)
	case "hl":
		b.clientHWIDMenuAdmin(ctx, chat, rest)
	case "ei":
		b.clientExpiryPrompt(ctx, chat, rest)
	case "qi":
		b.clientQuotaPrompt(ctx, chat, rest)
	case "hi":
		b.clientHWIDPrompt(ctx, chat, rest)
	case "nt":
		b.clientNotePrompt(ctx, chat, rest)
	case "cs":
		b.adminCountryMenu(ctx, chat, rest)
	case "csd":
		b.adminCountrySet(ctx, chat, rest)
	case "hls":
		b.adminHWIDSet(ctx, chat, rest)
	case "ni":
		b.beginRentInput(ctx, chat, "node:"+rest)
	case "mi":
		b.beginRentInput(ctx, chat, "master")
	case "ne":
		nid, d := splitCallback(rest)
		b.nodeExpirySet(ctx, chat, nid, d)
	case "no":
		b.sendMessage(ctx, chat, "Отменено.", mainMenu())
	default:
		b.sendMessage(ctx, chat, "Неизвестное действие. /menu", mainMenu())
	}
}

// splitCallback — защитный разбор callback_data (УРОК: не паниковать на малформ).
func splitCallback(data string) (prefix, rest string) {
	i := strings.Index(data, ":")
	if i < 0 {
		return data, ""
	}
	return data[:i], data[i+1:]
}

func (b *Bot) handleMenu(ctx context.Context, chat int64, action string) {
	b.clearQuickInput(chat)
	switch action {
	case "main", "":
		b.overview(ctx, chat, false)
	case "users":
		b.usersList(ctx, chat)
	case "nodes", "doctor":
		b.controlMenu(ctx, chat, action)
	case "status":
		b.overview(ctx, chat, true)
	default:
		b.sendMessage(ctx, chat, "🏠 Главное меню:", mainMenu())
	}
}

func (b *Bot) handleMessage(ctx context.Context, chat int64, text string) {
	defer func() {
		if r := recover(); r != nil {
			logx.Component("bot").Error("panic в обработке сообщения")
		}
	}()
	if chat <= 0 {
		return
	}
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "/") {
		b.mu.Lock()
		delete(b.states, chat)
		delete(b.menus, chat)
		b.mu.Unlock()
	}
	// INVITE-LINK самопривязки (P0 #4): /start <claim-token> — НЕ только админ.
	// УРОК (panels-research 3x-ui Invite Link): админ шлёт ссылку t.me/<bot>?start=<token>,
	// первый открывший привязан к клиенту. Killer-UX: родственник сам смотрит трафик/срок/QR.
	if strings.HasPrefix(text, "/start ") {
		token := strings.TrimSpace(strings.TrimPrefix(text, "/start "))
		if token != "" {
			b.handleClaim(ctx, chat, token)
			return
		}
	}
	// привязанный клиент (не админ): клиентское меню (трафик/срок/подписка)
	if !b.owner(chat) {
		if cl := b.linkedClient(chat); cl != nil {
			b.clientMenu(context.WithValue(ctx, clientTarget{}, refFor(*cl)), chat, text)
		}
		return // не привязан и не админ — игнор (защита от посторонних)
	}
	// УРОК: если идёт мастер создания (step=email) — текст = email, не команда.
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	// Режим ввода числа дней аренды: любое сообщение = число (команда — отмена).
	if st != nil && st.Step == "rent_days" {
		if strings.HasPrefix(text, "/") {
			b.mu.Lock()
			delete(b.states, chat)
			b.mu.Unlock()
		} else {
			b.applyRentDays(ctx, chat, text)
			return
		}
	}
	if st != nil && st.Step == "quick_search" {
		b.quickSearch(ctx, chat, text)
		return
	}
	if st != nil && st.Step == "email" && !strings.HasPrefix(text, "/") {
		b.addUserEmail(ctx, chat, text)
		return
	}
	if st != nil && st.Step == "days_custom" && !strings.HasPrefix(text, "/") {
		b.addUserDays(ctx, chat, text)
		return
	}
	if st != nil && st.Step == "hwid_custom" && !strings.HasPrefix(text, "/") {
		b.addUserHwid(ctx, chat, text)
		return
	}
	if st != nil && st.Step == "note" && !strings.HasPrefix(text, "/") {
		b.addUserNote(ctx, chat, text)
		return
	}
	if st != nil && strings.HasPrefix(st.Step, "client_") && !strings.HasPrefix(text, "/") {
		switch st.Step {
		case "client_expiry":
			b.applyClientExpiry(context.WithValue(ctx, clientTarget{}, st.renewal), chat, st.Email, text)
		case "client_quota":
			b.applyClientQuota(ctx, chat, st.Email, text)
		case "client_hwid":
			b.applyClientHWID(ctx, chat, st.Email, text)
		case "client_note":
			b.applyClientNote(ctx, chat, st.Email, text)
		}
		return
	}
	switch {
	case text == "/start" || text == "/menu" || text == "/help":
		b.handleMenu(ctx, chat, "main")
	case text == "/status":
		b.handleMenu(ctx, chat, "status")
	case text == "/server":
		b.serverInfo(ctx, chat)
	case text == "/users":
		b.usersList(ctx, chat)
	case text == "/nodes" || text == "/doctor":
		b.handleMenu(ctx, chat, text[1:])
	case text == "/rent" || text == "/expiry":
		b.nodeExpiryList(ctx, chat)
	case text == "/subs":
		b.usersList(ctx, chat)
	case text == "/adduser":
		b.addUserStart(ctx, chat)
	default:
		if strings.HasPrefix(text, "/") {
			b.sendMessage(ctx, chat, "Неизвестная команда. Откройте /menu.", mainMenu())
		} else {
			b.handleMenu(ctx, chat, "main")
		}
	}
}
