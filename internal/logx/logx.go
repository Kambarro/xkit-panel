// Package logx — единая точка логирования панели.
//
// Два режима:
//   - Init(level) — только stderr (текстовый slog), как раньше;
//   - InitFile(dir, maxMB, keepDays) — добавляет файловый writer с ротацией:
//     JSON-строки в <dir>/panel.log, ротация по размеру (maxMB) и хранению
//     (keepDays дней / не больше keepMaxFiles файлов). Каталог 0700, файл 0600.
//
// Multiwriter: stderr (текст, как сейчас) + файл (JSON). Оба проходят через
// санитайзер: поля с ключом token|secret|password|key|cookie|authorization → "***".
//
// Если файл не открылся — InitFile возвращает ошибку, старт панели НЕ блокируется:
// логгер остаётся stderr-only, вызывающий код пишет событие warn.
package logx

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sensitiveKeyRe — ключи, значения которых маскируются в логах.
// Секреты (токены, пароли, ключи, cookie, Authorization) никогда не пишутся в файл.
var sensitiveKeyRe = regexp.MustCompile(`(?i)^(token|secret|password|passwd|key|cookie|authorization|auth|api_key|apikey|bearer|credential|session|pass)$`)

// isSensitiveKey — ЕДИНАЯ политика «это имя секретно» для attr и для msg.
// Точное имя (token, password, ...) или префиксное/суффиксное (agent_token,
// client_secret, XKIT-API-KEY, api_key). Нечувствительные ключи (id, query,
// node, err) проходят без изменений.
func isSensitiveKey(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "" {
		return false
	}
	if sensitiveKeyRe.MatchString(l) {
		return true
	}
	for _, suf := range []string{
		"_token", "-token", "_secret", "-secret", "_password", "_passwd",
		"_pass", "_key", "-key", "_cookie", "_credential", "apikey", "api_key",
	} {
		if strings.HasSuffix(l, suf) {
			return true
		}
	}
	return false
}

// ---- маскировка секретов в свободном тексте (msg) ----
//
// R-04: санитайзер атрибутов маскирует значения только по ИМЕНИ ключа, но
// секреты часто оказываются внутри msg — например, log.Printf("execLogged:
// ... args=%v", ...) вставлял значения аргументов прямо в текст. Чтобы закрыть
// все источники (msg из log.Printf, ручные сообщения, ошибки), вводим
// sanitizeMsg: единая логика маскирования свободного текста в logx.
//
// Паттерны (порядок важен — от специфичных к общим):
//   1. Bearer <токен>            → Bearer ***
//   2. key=value / key: "value"  → key=***   для ключей, содержащих
//      token|secret|password|passwd|credential|session|bearer|api[_-]?key|
//      apikey|authorization|auth (ловит agent_token, client_secret и т.п.)
//   3. длинные base64-подобные   → ***       (≥32 символа из [A-Za-z0-9+/=])
//      — закрывает JWT, opaque-токены, ключи; обычные короткие тексты не задеты.
//
// Обычные сообщения лога («нода down», «запрос», «login») не содержат этих
// паттернов и проходят без изменений.

var (
	bearerRe = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	// keyNameRe — кандидаты в имена ключей внутри свободного текста. Маска
	// решается по isSensitiveKey, а значение вырезается вручную (см. sanitizeMsg):
	// одним regex нельзя — жадное «ключ: значение» съедало вложенный `token=` в
	// строках вида `probe: token=...`.
	keyNameRe = regexp.MustCompile(`\b([A-Za-z_][\w.-]{0,63})\b`)
	longB64Re = regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`)
)

// sanitizeMsg маскирует секретоподобные фрагменты в свободном тексте msg.
// Не ломает обычные тексты: маскируются только значения при секретных именах
// ключей (token=, password:, agent_token=, api_key= ...), Bearer-хвосты и
// ≥32-символьные base64-подобные подстроки.
func sanitizeMsg(s string) string {
	s = bearerRe.ReplaceAllString(s, "Bearer ***")
	var b strings.Builder
	last := 0
	for _, loc := range keyNameRe.FindAllStringSubmatchIndex(s, -1) {
		if len(loc) < 4 {
			continue
		}
		if !isSensitiveKey(s[loc[2]:loc[3]]) {
			continue
		}
		j := loc[1] // сразу после имени ключа
		for j < len(s) && (s[j] == ' ' || s[j] == '	') {
			j++
		}
		if j >= len(s) || (s[j] != ':' && s[j] != '=') {
			continue
		}
		j++
		for j < len(s) && (s[j] == ' ' || s[j] == '	') {
			j++
		}
		if j < len(s) && (s[j] == '"' || s[j] == '\'') {
			j++
		}
		k := j
		for k < len(s) && !strings.ContainsRune(" 	\n,;\"'})]", rune(s[k])) {
			k++
		}
		if k <= j || j < last {
			continue
		}
		b.WriteString(s[last:j])
		b.WriteString("***")
		last = k
	}
	b.WriteString(s[last:])
	return longB64Re.ReplaceAllString(b.String(), "***")
}

// keepMaxFiles — сколько ротированных файлов хранить сверх текущего (retention).
const keepMaxFiles = 5

// rotatingFile — файловый writer с size-ротацией и age/count-prune.
type rotatingFile struct {
	mu       sync.Mutex
	dir      string
	name     string
	path     string
	maxBytes int64
	keepDays int
	f        *os.File
}

// newRotatingFile создаёт/открывает файл лога. Каталог — 0700, файл — 0600.
func newRotatingFile(dir string, maxMB int, keepDays int) (*rotatingFile, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("log dir %s: %w", dir, err)
	}
	name := "panel.log"
	path := filepath.Join(dir, name)
	if maxMB < 1 {
		maxMB = 20
	}
	if keepDays < 1 {
		keepDays = 7
	}
	rf := &rotatingFile{dir: dir, name: name, path: path, maxBytes: int64(maxMB) * 1024 * 1024, keepDays: keepDays}
	if err := rf.open(); err != nil {
		return nil, err
	}
	// при старте — проредить старые ротации (пережили рестарт).
	rf.prune()
	return rf, nil
}

func (r *rotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open %s: %w", r.path, err)
	}
	r.f = f
	return nil
}

// Write пишет p в файл; при превышении размера — ротация.
func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return 0, fmt.Errorf("log file not open")
	}
	if st, err := r.f.Stat(); err == nil && st.Size()+int64(len(p)) > r.maxBytes {
		r.rotateLocked()
	}
	n, err := r.f.Write(p)
	return n, err
}

// rotateLocked — переименовать текущий файл в panel.log.<unix>, открыть новый.
func (r *rotatingFile) rotateLocked() {
	if r.f == nil {
		return
	}
	r.f.Close()
	r.f = nil
	stamp := time.Now().Unix()
	rotated := r.path + "." + strconv.FormatInt(stamp, 10)
	// если имя уже занято (несколько ротаций в одну секунду) — добавим суффикс.
	if _, err := os.Stat(rotated); err == nil {
		rotated += "_" + strconv.Itoa(int(time.Now().UnixNano()%1e6))
	}
	if err := os.Rename(r.path, rotated); err != nil {
		// не смогли переименовать — просто переоткроем (truncate не делаем, не теряем данные)
		r.open()
		return
	}
	r.open()
	r.prune()
}

// prune — удалить ротации старше keepDays и лишние сверх keepMaxFiles.
func (r *rotatingFile) prune() {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return
	}
	type rot struct {
		name  string
		ts    int64
		mtime time.Time
	}
	var rots []rot
	for _, e := range entries {
		n := e.Name()
		if !strings.HasPrefix(n, r.name+".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		tsStr := strings.TrimPrefix(n, r.name+".")
		// имя может быть <unix> или <unix>_<suffix>; берём первую часть до '_'.
		if i := strings.IndexByte(tsStr, '_'); i >= 0 {
			tsStr = tsStr[:i]
		}
		ts, _ := strconv.ParseInt(tsStr, 10, 64)
		rots = append(rots, rot{name: n, ts: ts, mtime: info.ModTime()})
	}
	// новые сверху
	sort.Slice(rots, func(i, j int) bool { return rots[i].ts > rots[j].ts })
	cutoff := time.Now().AddDate(0, 0, -r.keepDays)
	for i, rt := range rots {
		stale := i >= keepMaxFiles
		if rt.ts > 0 {
			if time.Unix(rt.ts, 0).Before(cutoff) {
				stale = true
			}
		} else if rt.mtime.Before(cutoff) {
			stale = true
		}
		if stale {
			os.Remove(filepath.Join(r.dir, rt.name))
		}
	}
}

// Path — путь к текущему файлу лога (для /api/logs/download).
func (r *rotatingFile) Path() string { return r.path }

// Close закрывает файл.
func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}

// ---- санитайзер ----

// sanitizeAttr — маскирует значения чувствительных ключей → "***".
// R-04: дополнительно санитизирует msg (свободный текст) — туда попадают
// значения из log.Printf и ручных сообщений. Единая логика маски текста — в
// sanitizeMsg (logx), не дублируется в пакетах-вызывателях.
func sanitizeAttr(_ []string, a slog.Attr) slog.Attr {
	if a.Key == "" {
		return a
	}
	if a.Key == slog.MessageKey {
		if s := a.Value.String(); s != "" {
			a.Value = slog.StringValue(sanitizeMsg(s))
		}
		return a
	}
	if isSensitiveKey(a.Key) {
		a.Value = slog.StringValue("***")
		return a
	}
	return a
}

// Init настраивает глобальный логгер: stderr (текст), уровень info по умолчанию.
// level: "debug" | "info" | "warn" | "error".
func Init(level string) {
	lv := parseLevel(level)
	h := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv, ReplaceAttr: sanitizeAttr})
	slog.SetDefault(slog.New(h))
}

// InitFile включает файловый writer с ротацией поверх stderr (multiwriter).
// Каталог dir — 0700, файл 0600. При ошибке открытия глобальный логгер НЕ меняется
// (остаётся stderr-only), ошибка возвращается вызывающему — старт не блокируется.
func InitFile(dir string, maxMB int, keepDays int, level string) error {
	rf, err := newRotatingFile(dir, maxMB, keepDays)
	if err != nil {
		return err
	}
	lv := parseLevel(level)
	stderrH := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv, ReplaceAttr: sanitizeAttr})
	fileH := slog.NewJSONHandler(rf, &slog.HandlerOptions{Level: lv, ReplaceAttr: sanitizeAttr})
	slog.SetDefault(slog.New(&multiHandler{stderrH, fileH}))
	return nil
}

// multiHandler — fan-out на stderr + файловый обработчик.
type multiHandler struct {
	a, b slog.Handler
}

func (m *multiHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return m.a.Enabled(ctx, l) || m.b.Enabled(ctx, l)
}

func (m *multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &multiHandler{m.a.WithAttrs(attrs), m.b.WithAttrs(attrs)}
}

func (m *multiHandler) WithGroup(name string) slog.Handler {
	return &multiHandler{m.a.WithGroup(name), m.b.WithGroup(name)}
}

func (m *multiHandler) Handle(ctx context.Context, r slog.Record) error {
	// оба обработчика пишут независимо; ошибка файлового не глушит stderr.
	if err := m.a.Handle(ctx, r.Clone()); err != nil {
		return err
	}
	return m.b.Handle(ctx, r.Clone())
}

// parseLevel — строка → slog.Level.
func parseLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Component возвращает логгер с постоянным полем component (имя подсистемы).
func Component(name string) *slog.Logger {
	return slog.Default().With("component", name)
}

// ---- путь к файлу лога (для /api/logs/download) ----

var (
	globalLogPathMu sync.RWMutex
	globalLogPath   string
)

// SetLogPath запоминает путь к файлу лога (вызывается из main после InitFile).
func SetLogPath(p string) {
	globalLogPathMu.Lock()
	globalLogPath = p
	globalLogPathMu.Unlock()
}

// LogPath возвращает путь к файлу лога ("" если файловое логирование выключено).
func LogPath() string {
	globalLogPathMu.RLock()
	defer globalLogPathMu.RUnlock()
	return globalLogPath
}

// MarshalLogEntry — сериализация строки лога в JSON (для тестов/совместимости).
func MarshalLogEntry(entry map[string]any) string {
	b, err := json.Marshal(entry)
	if err != nil {
		return "{}"
	}
	return string(b)
}
