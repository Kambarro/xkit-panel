package bot

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/kambarro/xkit-panel/internal/util"
	"html"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

func esc(s string) string { return html.EscapeString(s) }

// --- статус / списки ---

// serverInfo — /server (админ): сводка «О сервере» текстом. Та же сводка, что
// /api/server/info: SSH-порт (с командой), домен, IP, версия панели/ОС, ядро,
// дата установки. SSH-порт из settings (main.go читает /var/lib/xkit-panel/ssh_port)
// или из файла; пусто → «22 (по умолчанию)».
func (b *Bot) serverInfo(ctx context.Context, chat int64) {
	b.sendMessage(ctx, chat, b.serverInfoText(), mainMenu())
}

// serverInfoText — формирование текста сводки «О сервере» (чистая, тестируемая
// без сети/Telegram). Значения — те же источники, что у /api/server/info.
func (b *Bot) serverInfoText() string {
	sshPort := b.store.GetSetting("ssh_port", "")
	if sshPort == "" {
		sshPort = systemapi.SSHPortFromFile()
	}
	en := b.store.GetSetting("locale", "ru") == "en"
	label := func(ru, english string) string {
		if en {
			return english
		}
		return ru
	}
	sshLabel := sshPort
	if sshPort == "" {
		sshLabel = label("22 (по умолчанию)", "22 (default)")
	}
	ips := systemapi.FetchPublicIPs().WithOverride(b.store.GetSetting("public_ip", ""))
	address := func(a systemapi.PublicAddress) string {
		if a.IP != "" {
			return esc(a.IP)
		}
		if a.Status == "absent" {
			return label("нет", "not configured")
		}
		return label("ошибка проверки", "lookup failed")
	}
	os := systemapi.OSRelease()
	if os == "" {
		os = "—"
	}
	kernel := systemapi.KernelVersion()
	if kernel == "" {
		kernel = "—"
	}
	install := systemapi.InstallDate()
	if install == "" {
		install = "—"
	}
	version := b.version
	if version == "" {
		version = "—"
	}
	return fmt.Sprintf("🖥 <b>%s</b>\n\nSSH: <code>ssh -p %s root@%s</code>\n"+
		"%s: %s\nIPv4: %s\nIPv6: %s\n%s: %s\n%s: %s\n%s: %s\n%s: %s",
		label("О сервере", "Server info"), esc(sshLabel), esc(b.domain), label("Домен", "Domain"), esc(b.domain), address(ips.V4), address(ips.V6),
		label("Версия панели", "Panel version"), esc(version), label("ОС", "OS"), esc(os), label("Ядро", "Kernel"), esc(kernel), label("Установлена", "Installed"), esc(install))
}

func (b *Bot) status(ctx context.Context, chat int64) {
	var clients, nodes, alive int
	b.store.DB().QueryRow(`SELECT COUNT(*) FROM clients WHERE enabled=1`).Scan(&clients)
	b.store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&nodes)
	b.store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1 AND health='alive'`).Scan(&alive)
	msg := fmt.Sprintf("📊 <b>Статус XKIT Panel</b>\n\n👥 Клиентов: %d\n🖥 Нод: %d (живых: %d)\n🌐 Мастер: %s", clients, nodes, alive, esc(b.domain))
	b.sendMessage(ctx, chat, msg, mainMenu())
}

// clientDisplayName — человекочитаемое имя: Name, иначе email без техсуффикса.
func clientDisplayName(c store.Client) string {
	if name := strings.TrimSpace(c.Name); name != "" {
		// страховка от старых записей, где Name = технический email
		return displayFromEmail(name)
	}
	return displayFromEmail(c.Email)
}

// displayFromEmail — имя без технического суффикса @xkit.local.
func displayFromEmail(email string) string {
	return strings.TrimSuffix(email, "@xkit.local")
}

// displayNameByEmail — имя клиента из БД, иначе email без техсуффикса.
// ЕДИНАЯ точка отображения: технический email (@xkit.local) клиенту не показываем.
func (b *Bot) displayNameByEmail(email string) string {
	if cl, err := b.store.GetClient(email); err == nil && cl != nil {
		return clientDisplayName(*cl)
	}
	return displayFromEmail(email)
}

// usersPerPage — сколько клиентов показывать на одной странице списка.
const usersPerPage = 8

func (b *Bot) usersList(ctx context.Context, chat int64) {
	b.usersListPage(ctx, chat, 0)
}

// usersListPage — список клиентов постранично (page с 0).
func (b *Bot) usersListPage(ctx context.Context, chat int64, page int) {
	b.quickList(ctx, chat, page, "")
}

func (b *Bot) quickList(ctx context.Context, chat int64, page int, query string) {
	b.clearQuickInput(chat)
	clients, err := b.store.AllClientsContext(ctx)
	if err != nil {
		b.sendMessage(ctx, chat, "Не удалось загрузить пользователей.", kb([][][2]string{{{"Повторить", "m:users"}, {"Меню", "m:main"}}}))
		return
	}
	if query != "" {
		filtered := clients[:0]
		for _, cl := range clients {
			if strings.Contains(strings.ToLower(clientDisplayName(cl)), query) {
				filtered = append(filtered, cl)
			}
		}
		clients = filtered
		if len(clients) == 0 {
			b.sendMessage(ctx, chat, "Никого не нашли. Попробуйте другую часть имени.", kb([][][2]string{{{"🔎 Найти", "quick:search"}, {"⬅️ Пользователи", "m:users"}}}))
			return
		}
	}
	total := len(clients)
	totalPages := (total + usersPerPage - 1) / usersPerPage
	page = max(0, min(page, totalPages-1))
	start := page * usersPerPage
	end := start + usersPerPage
	if end > total {
		end = total
	}
	var rows [][][2]string
	for _, cl := range clients[start:end] {
		icon := "👤 "
		if !cl.Enabled {
			icon = "⏸ "
		}
		rows = append(rows, [][2]string{{icon + clientDisplayName(cl), "u:" + cl.Email}})
	}
	pageButton := func(n int) string {
		if query != "" {
			return fmt.Sprintf("quick:page:%d:%s", n, query)
		}
		return fmt.Sprintf("ul:%d", n)
	}
	var navRow [][2]string
	if page > 0 {
		navRow = append(navRow, [2]string{"← Назад", pageButton(page - 1)})
	}
	if page+1 < totalPages {
		navRow = append(navRow, [2]string{"Вперёд →", pageButton(page + 1)})
	}
	if len(navRow) > 0 {
		rows = append(rows, navRow)
	}
	rows = append(rows, [][2]string{{"➕ Создать", "au:start"}, {"🔎 Найти", "quick:search"}})
	title := "👥 <b>Пользователи</b>"
	if query != "" {
		title = "🔎 <b>Результаты поиска</b>"
		rows = append(rows, [][2]string{{"⬅️ Пользователи", "m:users"}})
	} else {
		rows = append(rows, [][2]string{{"🏠 Меню", "m:main"}})
	}
	if totalPages > 1 {
		title += fmt.Sprintf(" (стр. %d/%d)", page+1, totalPages)
	} else if total == 0 {
		title = "Пользователей пока нет."
	}
	b.sendMessage(ctx, chat, title, kb(rows), clients[start:end]...)
}

func (b *Bot) nodesList(ctx context.Context, chat int64) {
	b.nodesListView(ctx, chat, "🖥 <b>Ноды</b>")
}

// nodesListView — список нод со сроком аренды (expiry). title — заголовок
// (для /rent другой акцент). Аренда: «до дата (N дн.)», «ИСТЕКЛА», «бессрочно».
func (b *Bot) nodesListView(ctx context.Context, chat int64, title string) {
	rows, err := b.store.DB().Query(`SELECT name,country,host,health,COALESCE(expiry,0) FROM nodes WHERE enabled=1 ORDER BY country,priority`)
	if err != nil {
		b.sendMessage(ctx, chat, "Ошибка чтения нод: "+esc(err.Error()), mainMenu())
		return
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString(title + "\n\n")
	n := 0
	now := time.Now()
	for rows.Next() {
		var name, country, host, health string
		var exp int64
		rows.Scan(&name, &country, &host, &health, &exp)
		icon := "🟢"
		if health == "down" {
			icon = "🔴"
		} else if health != "alive" {
			icon = "🟡"
		}
		rent := rentalLabel(now, exp, "02.01.2006")
		sb.WriteString(fmt.Sprintf("%s %s [%s] %s\n   аренда: %s\n", icon, esc(name), esc(country), esc(host), rent))
		n++
	}
	if n == 0 {
		sb.WriteString("Нод нет. Добавьте в веб-панели.")
	}
	b.sendMessage(ctx, chat, sb.String(), mainMenu())
}

func (b *Bot) clearQuickInput(chat int64) {
	b.mu.Lock()
	delete(b.states, chat)
	b.mu.Unlock()
}

func (b *Bot) userCard(ctx context.Context, chat int64, email string) {
	b.clearQuickInput(chat)
	cl := b.menuClient(ctx, email)
	if cl == nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	status := "🟢 включён"
	toggleLabel, action := "⏸ Приостановить", "pause"
	if !cl.Enabled {
		status = "⏸ приостановлен"
		toggleLabel, action = "▶️ Включить", "enable"
	}
	if limit := quickLimit(*cl); limit != "" {
		status += "\n⚠️ " + limit
	}
	used := humanBytes(cl.UsedBytes)
	quota := "безлимит"
	if cl.QuotaBytes > 0 {
		quota = humanBytes(cl.QuotaBytes)
	}
	expiry, _ := daysLeftStr(cl.Expiry)
	var tgChat int64
	if err := b.store.DB().QueryRowContext(ctx, `SELECT tg_chat_id FROM clients WHERE email=?`, email).Scan(&tgChat); err != nil {
		b.sendMessage(ctx, chat, "Не удалось загрузить карточку.", quickBack(email))
		return
	}
	tgState := "— не привязан"
	if tgChat != 0 {
		tgState = "✅ привязан"
	}
	devCount := b.store.DeviceCount(email)
	lim := b.store.ClientHWIDLimit(email)
	limStr := "∞"
	if lim > 0 {
		limStr = fmt.Sprintf("%d", lim)
	}
	msg := fmt.Sprintf("👤 <b>%s</b>\n\nСтатус: %s\nTelegram: %s\nТрафик: %s / %s\nСрок: %s\nСтрана: %s\nУстройства: %d из %s",
		esc(clientDisplayName(*cl)), status, tgState, used, quota, expiry, esc(cl.Country), devCount, limStr)
	if note := strings.TrimSpace(b.clientNote(email)); note != "" {
		msg += "\n📝 " + esc(note)
	}
	var rows [][][2]string
	if cl.Enabled && quickLimit(*cl) == "" {
		rows = append(rows, [][2]string{{"🔗 Ссылка", "sub:" + email}, {"QR-код", "qr:" + email}})
		if tgChat == 0 {
			rows = append(rows, [][2]string{{"📲 Пригласить в бот", "i:" + email}})
		}
	}
	rows = append(rows, [][2]string{{toggleLabel, "quick:" + action + ":" + email}, {"📅 Продлить", "e:" + email}}, [][2]string{{"⬅️ Пользователи", "m:users"}, {"🏠 Меню", "m:main"}})
	b.sendMessage(ctx, chat, msg, kb(rows), *cl)
}

// userSubscription — УРОК XKIT: ОДНО HTML-сообщение, ссылки в <pre> блоках
// (Telegram даёт кнопку «копировать» на каждый блок — чистый URL, не куча сообщений).
func (b *Bot) userSubscription(ctx context.Context, chat int64, email string) {
	cl := b.menuClient(ctx, email)
	if cl == nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	delivery := adminDelivery(ctx, chat, *cl)
	subURL := b.quickSubscriptionURL(delivery, *cl)
	if subURL == "" {
		b.sendMessage(ctx, chat, "⚠️ Ссылка недоступна. Проверьте состояние подписки.", quickBack(email))
		return
	}
	msg := fmt.Sprintf("🔗 <b>Подписка %s</b>\n\n<pre>%s</pre>\nСкопируйте ссылку в INCY или Happ.", esc(clientDisplayName(*cl)), esc(subURL))
	b.sendMessage(delivery, chat, msg, kb([][][2]string{{{"QR-код", "qr:" + email}}, {{"⬅️ Карточка", "u:" + email}}}), *cl)
}

// --- пошаговый мастер создания (УРОК: для не-технарей, без точных команд) ---

func (b *Bot) handleAddUser(ctx context.Context, chat int64, rest string) {
	// rest: start / email:<...> не используется (email текстом) / days:<n> / gb:<n> / cancel
	action, val := splitCallback(rest)
	switch action {
	case "start":
		b.addUserStart(ctx, chat)
	case "country":
		b.addUserCountryPicked(ctx, chat, val)
	case "days":
		b.addUserDays(ctx, chat, val)
	case "daysc":
		b.addUserDaysCustomPrompt(ctx, chat)
	case "hwdc":
		b.addUserHwidCustomPrompt(ctx, chat)
	case "gb":
		b.addUserGB(ctx, chat, val)
	case "hw":
		b.addUserHwid(ctx, chat, val)
	case "noteskip":
		b.addUserNoteSkip(ctx, chat)
	case "cancel":
		b.mu.Lock()
		delete(b.states, chat)
		b.mu.Unlock()
		b.sendMessage(ctx, chat, "Создание отменено.", mainMenu())
	default:
		b.addUserStart(ctx, chat)
	}
}

func (b *Bot) addUserStart(ctx context.Context, chat int64) {
	b.setEditState(chat, "email", "")
	b.sendMessage(ctx, chat, "👤 <b>Создание пользователя</b>\n\nВведите имя, например <code>alex</code>. Сразу создам подписку без ограничений срока, трафика и устройств.", kb([][][2]string{{{"Отмена", "au:cancel"}}}))
}

func (b *Bot) addUserEmail(ctx context.Context, chat int64, text string) {
	name := strings.TrimSpace(text)
	email := name
	if !strings.Contains(email, "@") {
		email += "@xkit.local"
	}
	if name == "" || !validEmail(email) {
		b.sendMessage(ctx, chat, "Введите имя латиницей: до 53 символов, можно цифры и . _ + - или адрес с @ до 64 символов.", kb([][][2]string{{{"Отмена", "au:cancel"}}}))
		return
	}
	b.mu.Lock()
	st := b.states[chat]
	if st == nil || st.Step != "email" {
		b.mu.Unlock()
		return
	}
	delete(b.states, chat)
	b.mu.Unlock()
	cl := store.Client{Email: email, Name: name, Country: "any", Enabled: true, UUID: newUUID(), SubID: randHex(8)}
	if err := b.quickCreate(ctx, cl); err != nil {
		b.sendMessage(ctx, chat, "⚠️ "+esc(err.Error()), kb([][][2]string{{{"⬅️ Пользователи", "m:users"}}}))
		return
	}
	delivery := adminDelivery(ctx, chat, cl)
	link := b.quickSubscriptionURL(delivery, cl)
	if link == "" {
		b.sendMessage(ctx, chat, "⚠️ Пользователь сохранён, но не удалось проверить подписку. Проверьте её в панели.", quickBack(email), cl)
		return
	}
	b.sendMessage(delivery, chat, "👤 <b>"+esc(clientDisplayName(cl))+"</b> · бессрочно · без лимитов\n\nПодписка:\n<pre>"+esc(link)+"</pre>", kb([][][2]string{
		{{"QR-код", "qr:" + email}, {"Пригласить в бот", "i:" + email}},
		{{"Карточка", "u:" + email}, {"⬅️ Пользователи", "m:users"}},
	}), cl)
}

// nodeCountries — живые страны (включённые ноды) для выбора при создании.
func (b *Bot) nodeCountries() []string {
	rows, err := b.store.DB().Query(`SELECT DISTINCT country FROM nodes WHERE enabled=1 AND country<>'' ORDER BY country`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if rows.Scan(&c) == nil && c != "" {
			out = append(out, c)
		}
	}
	return out
}

// flagEmoji — эмодзи-флаг по ISO-коду страны (DE → 🇩🇪), иначе 🌍.
func flagEmoji(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 {
		return "🌍"
	}
	var r []rune
	for _, c := range cc {
		if c < 'A' || c > 'Z' {
			return "🌍"
		}
		r = append(r, rune(0x1F1E6)+c-'A')
	}
	return string(r)
}

// askUserCountryOrDays — если есть ноды, сначала спрашиваем страну выхода;
// иначе сразу срок. Единый вид: страна → дни → трафик → устройства.
func (b *Bot) askUserCountryOrDays(ctx context.Context, chat int64, email string) {
	countries := b.nodeCountries()
	if len(countries) == 0 {
		b.mu.Lock()
		b.states[chat] = &addState{Step: "days", Email: email}
		b.mu.Unlock()
		b.addUserDaysPrompt(ctx, chat)
		return
	}
	b.mu.Lock()
	b.states[chat] = &addState{Step: "country", Email: email}
	b.mu.Unlock()
	var rows [][][2]string
	var cur [][2]string
	for _, c := range countries {
		cur = append(cur, [2]string{flagEmoji(c) + " " + c, "au:country:" + c})
		if len(cur) == 3 {
			rows = append(rows, cur)
			cur = nil
		}
	}
	if len(cur) > 0 {
		rows = append(rows, cur)
	}
	rows = append(rows, [][2]string{{"🌐 Any — лучшая из всех", "au:country:any"}})
	rows = append(rows, [][2]string{{"❌ Отмена", "au:cancel"}})
	b.sendMessage(ctx, chat, fmt.Sprintf("👤 <b>%s</b>\n\nСтрана выхода — куда направить трафик:", esc(displayFromEmail(email))), kb(rows))
}

// addUserCountryPicked — выбрана страна (au:country:<C>), переходим к сроку.
func (b *Bot) addUserCountryPicked(ctx context.Context, chat int64, country string) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	if strings.EqualFold(country, "any") {
		country = "any"
	}
	b.mu.Lock()
	st.Country = country
	st.Step = "days"
	b.mu.Unlock()
	b.addUserDaysPrompt(ctx, chat)
}

// addUserDaysPrompt — экран срока: пресеты + своё число.
func (b *Bot) addUserDaysPrompt(ctx context.Context, chat int64) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	countryLine := ""
	if st.Country != "" {
		countryLine = " · " + esc(st.Country)
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("👤 <b>%s</b>%s\n\nСколько дней доступа? (0 — бессрочно)", esc(st.Email), countryLine),
		kb([][][2]string{
			{{"30 дней", "au:days:30"}, {"90 дней", "au:days:90"}},
			{{"365 дней", "au:days:365"}, {"♾ Бессрочно", "au:days:0"}},
			{{"✏️ Своё число дней", "au:daysc"}},
			{{"❌ Отмена", "au:cancel"}},
		}))
}

func (b *Bot) addUserDays(ctx context.Context, chat int64, val string) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	days, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || days < 0 || days > 3650 {
		b.sendMessage(ctx, chat, "⚠️ Введите число дней от 0 до 3650 (0 — бессрочно).", "")
		return
	}
	b.mu.Lock()
	st.Step = "gb"
	st.Days = days
	b.mu.Unlock()
	dlabel := fmt.Sprintf("%d дней", days)
	if days == 0 {
		dlabel = "бессрочно"
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("👤 <b>%s</b> · %s\n\nЛимит трафика:", esc(st.Email), dlabel),
		kb([][][2]string{
			{{"50 ГБ", "au:gb:50"}, {"100 ГБ", "au:gb:100"}},
			{{"200 ГБ", "au:gb:200"}, {"♾ Безлимит", "au:gb:0"}},
			{{"❌ Отмена", "au:cancel"}},
		}))
}

// addUserDaysCustomPrompt — ручной ввод числа дней (au:daysc).
func (b *Bot) addUserDaysCustomPrompt(ctx context.Context, chat int64) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	b.mu.Lock()
	st.Step = "days_custom"
	b.mu.Unlock()
	b.sendMessage(ctx, chat, fmt.Sprintf("👤 <b>%s</b>\n\nВведите срок в днях числом (0 — бессрочно, максимум 3650):", esc(st.Email)), "")
}

func (b *Bot) addUserGB(ctx context.Context, chat int64, val string) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	gb := atoiSafe(val)
	b.mu.Lock()
	st.Step = "hwid"
	b.mu.Unlock()
	label := fmt.Sprintf("%d ГБ", gb)
	if gb == 0 {
		label = "безлимит"
	}
	// Шаг 4/5: лимит устройств (HWID). 0 = безлимит.
	b.sendMessage(ctx, chat, fmt.Sprintf("👤 <b>%s</b> · трафик: %s\n\nЛимит устройств (одновременные подключения):", esc(st.Email), label),
		kb([][][2]string{
			{{"1 устройство", "au:hw:1"}, {"2 устройства", "au:hw:2"}},
			{{"3 устройства", "au:hw:3"}, {"♾ Безлимит", "au:hw:0"}},
			{{"✏️ Своё число устройств", "au:hwdc"}},
			{{"❌ Отмена", "au:cancel"}},
		}))
	// сохраняем выбранный gb в состоянии через отдельное поле Days? Используем Days для дней,
	// gb передадим через RentTarget (переиспользуем как строковый слот).
	b.mu.Lock()
	if st2 := b.states[chat]; st2 != nil {
		st2.RentTarget = fmt.Sprintf("%d", gb)
	}
	b.mu.Unlock()
}

// addUserHwidCustomPrompt — ручной ввод лимита устройств (au:hwdc).
func (b *Bot) addUserHwidCustomPrompt(ctx context.Context, chat int64) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	b.mu.Lock()
	st.Step = "hwid_custom"
	b.mu.Unlock()
	b.sendMessage(ctx, chat, "Введите лимит устройств числом (0 — безлимит, максимум 100):", "")
}

// addUserHwid — выбран лимит устройств. Переходим к шагу комментария.
func (b *Bot) addUserHwid(ctx context.Context, chat int64, val string) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	// Валидация ДО удаления состояния: при ошибке мастер остаётся на шаге.
	hwid, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || hwid < 0 || hwid > 100 {
		b.sendMessage(ctx, chat, "⚠️ Введите число устройств от 0 до 100 (0 — безлимит).", "")
		return
	}
	b.mu.Lock()
	st.Hwid = hwid
	st.Step = "note"
	b.mu.Unlock()
	// Шаг 5/5: комментарий (можно пропустить).
	b.sendMessage(ctx, chat, fmt.Sprintf("👤 <b>%s</b>\n\n💬 Комментарий к клиенту?\nОтправьте текст или нажмите «⏭ Без комментария».", esc(st.Email)),
		kb([][][2]string{
			{{"⏭ Без комментария", "au:noteskip"}},
			{{"❌ Отмена", "au:cancel"}},
		}))
}

// addUserNote — введён комментарий (текст), создаём клиента.
func (b *Bot) addUserNote(ctx context.Context, chat int64, text string) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	note := strings.TrimSpace(text)
	if len(note) > 500 {
		b.sendMessage(ctx, chat, "⚠️ Комментарий слишком длинный (максимум 500 символов). Введите ещё раз:", "")
		return
	}
	b.mu.Lock()
	st.Note = note
	b.mu.Unlock()
	b.finishCreateUser(ctx, chat)
}

// addUserNoteSkip — пропустить комментарий, создаём клиента без note.
func (b *Bot) addUserNoteSkip(ctx context.Context, chat int64) {
	b.mu.Lock()
	st := b.states[chat]
	if st != nil {
		st.Note = ""
	}
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	b.finishCreateUser(ctx, chat)
}

// finishCreateUser — финальное создание клиента из накопленного состояния.
func (b *Bot) finishCreateUser(ctx context.Context, chat int64) {
	b.mu.Lock()
	st := b.states[chat]
	delete(b.states, chat)
	b.mu.Unlock()
	if st == nil || st.Email == "" {
		b.addUserStart(ctx, chat)
		return
	}
	hwid := st.Hwid
	gb := atoiSafe(st.RentTarget) // слот, куда addUserGB положил ГБ
	b.sendMessage(ctx, chat, fmt.Sprintf("⏳ Создаю %s…", esc(st.Email)), "")
	cl, err := b.createClientRecord(st.Email, st.Days, gb, hwid, st.Country, st.Note)
	if err != nil {
		b.sendMessage(ctx, chat, fmt.Sprintf("⚠️ Не удалось создать %s.\nПричина: <pre>%s</pre>\nПопробуйте снова: 👥 Пользователи → Создать.", esc(st.Email), esc(err.Error())), mainMenu())
		return
	}
	dlabel := fmt.Sprintf("%d дней", st.Days)
	if st.Days == 0 {
		dlabel = "бессрочно"
	}
	glabel := fmt.Sprintf("%d ГБ", gb)
	if gb == 0 {
		glabel = "безлимит"
	}
	hlabel := fmt.Sprintf("%d", hwid)
	if hwid == 0 {
		hlabel = "∞"
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("✅ Пользователь <b>%s</b> создан.\nСрок: %s · Трафик: %s · Устройств: %s\nПодписка и QR — в карточке.", esc(st.Email), dlabel, glabel, hlabel),
		kb([][][2]string{
			{{"🔗 Подписка", "sub:" + cl.Email}},
			{{"🏠 Меню", "m:main"}},
		}), cl)
}

// createClient — создаёт клиента в SQLite (UUID/subId/expiry/quota) + выдаёт
// runtime-доступ через provisionCreate-хук (тот же application-service, что у API).
// УРОК: валидация на границе доверия, ошибка возвращается (не глотается).
// A-03: раньше только UpsertClient — подписка не работала до постороннего restart.
func (b *Bot) createClient(email string, days, gb, hwidLimit int, country, note string) error {
	_, err := b.createClientRecord(email, days, gb, hwidLimit, country, note)
	return err
}

func (b *Bot) createClientRecord(email string, days, gb, hwidLimit int, country, note string) (store.Client, error) {
	if !validEmail(email) {
		return store.Client{}, fmt.Errorf("недопустимое имя")
	}
	// Имя — не email: как веб-панель, добавляем технический суффикс @xkit.local
	// (Xray user требует email-формат). Отображаемое имя остаётся исходным.
	name := email
	if !strings.Contains(email, "@") {
		email = email + "@xkit.local"
	}
	var expiry int64
	if days > 0 {
		expiry = time.Now().AddDate(0, 0, days).Unix()
	}
	var quota int64
	if gb > 0 {
		quota = int64(gb) * 1024 * 1024 * 1024
	}
	var code uint32
	if country != "" && !strings.EqualFold(country, "any") {
		// CountryCode выдаёт код для новой страны (канон), Lookup вернул бы 0.
		code, _ = b.store.CountryCode(country)
	} else if strings.EqualFold(country, "any") {
		// "any" хранится буквально: balancer выбирает лучшую среди всех нод.
		// ProvisionClientAccess НЕ должен перезаписывать "any" на default country.
		country = "any"
	} else {
		country = "" // пусто = страна не задана (cascade подставит default)
	}
	cl := store.Client{
		Email:       email,
		UUID:        newUUID(),
		SubID:       randHex(8),
		Name:        name,
		Country:     country,
		CountryCode: code,
		Expiry:      expiry,
		QuotaBytes:  quota,
		Enabled:     true,
	}
	return cl, b.saveClient(context.Background(), cl, hwidLimit, strings.TrimSpace(note))
}

func (b *Bot) saveClient(ctx context.Context, cl store.Client, hwidLimit int, note string) error {
	created, err := b.store.InsertClientWithSettings(cl, hwidLimit, note)
	if err != nil {
		return err
	}
	if !created {
		return errClientExists
	}
	if b.provisionCreate != nil {
		if err := b.provisionCreate(ctx, cl.Email); err != nil {
			if err == ErrAccessUnconfirmed {
				return err
			}
			// Откат не должен удалять строку, созданную после этого запроса.
			if deleted, cleanupErr := b.store.DeleteClientIfCredentials(cl.Email, cl.UUID, cl.SubID); cleanupErr != nil {
				return fmt.Errorf("доступ не выдан: %w; не удалось удалить созданную запись: %v", err, cleanupErr)
			} else if !deleted {
				return fmt.Errorf("доступ не выдан: %w; запись изменилась", err)
			}
			return fmt.Errorf("доступ не выдан: %w", err)
		}
	}
	return nil
}

// CreateClient — публичная обёртка createClient для application-service/тестов.
func (b *Bot) CreateClient(email string, days, gb int) error {
	return b.createClient(email, days, gb, 0, "", "")
}

// DoDelete — публичная обёртка doDelete для application-service/тестов.
func (b *Bot) DoDelete(ctx context.Context, chat int64, email string) { b.doDelete(ctx, chat, email) }

// --- удаление (confirm) ---

func (b *Bot) confirmDelete(ctx context.Context, chat int64, email string) {
	b.sendMessage(ctx, chat, fmt.Sprintf("🗑 Удалить пользователя <b>%s</b>? Это действие необратимо.", esc(b.displayNameByEmail(email))),
		kb([][][2]string{
			{{"✅ Да, удалить", "yes:" + email}, {"❌ Нет", "no:" + email}},
		}))
}

func (b *Bot) doDelete(ctx context.Context, chat int64, email string) {
	// A-04: сначала отзыв live-доступа (RemoveUser + AWG peer + assignments),
	// потом DELETE clients — иначе credentials остаются живыми после «удалён».
	// R-02: fail-closed — при провале revoke строку не удаляем и не рапортуем успех.
	if b.provisionDelete != nil {
		if err := b.provisionDelete(ctx, email); err != nil {
			b.store.AddEvent("client_deleted", "error",
				"клиент "+email+" (бот): удаление отменено, доступ мог сохраниться. Ошибка отзыва доступа: "+err.Error(), "{}")
			b.sendMessage(ctx, chat, "⚠️ Не удалось отозвать доступ: "+esc(err.Error())+
				"\nПользователь <b>не удалён</b>. Повторите удаление.", mainMenu())
			return
		}
	}
	if _, err := b.store.DB().Exec(`DELETE FROM clients WHERE email=?`, email); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка удаления: "+esc(err.Error()), mainMenu())
		return
	}
	b.store.AddEvent("client_deleted", "warn", "клиент "+email+" удалён через бот", "{}")
	b.sendMessage(ctx, chat, fmt.Sprintf("🗑 Пользователь %s удалён.", esc(b.displayNameByEmail(email))), mainMenu())
}

// --- helpers ---

func validEmail(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	// '@' НЕ обязателен: имя клиента — просто логин (ion, alex, phone1);
	// email — лишь допустимый символ для совместимости.
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '_' || r == '@' || r == '+' || r == '-') {
			return false
		}
	}
	return true
}

func atoiSafe(s string) int { return util.AtoiSafe(s) }

func humanBytes(n int64) string { return util.HumanBytes(n) }

// newUUID — случайный UUID v4 (crypto/rand).
func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// randHex — случайная hex-строка (subId).
func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
