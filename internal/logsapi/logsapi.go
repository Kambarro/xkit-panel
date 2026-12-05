// Package logsapi — HTTP-эндпоинты логов и событий панели (этап 1.4).
// Вынесено из internal/api: домен зависит только от store и пути к файлу лога,
// поэтому не тянет за собой *api.Server.
package logsapi

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики логов/событий. LogFile отдаёт текущий путь panel.log
// (в проде задаётся при старте, в тестах переопределяется).
type API struct {
	Store   *store.Store
	LogFile func() string
}

// New — конструктор домена.
func New(st *store.Store, logFile func() string) *API {
	return &API{Store: st, LogFile: logFile}
}

func (a *API) logPath() string {
	if a.LogFile == nil {
		return ""
	}
	return a.LogFile()
}

// LogLine — распарсенная JSON-строка лога (поля slog: time,level,msg,component,…).
// Доп. поля сохраняются в fields для раскрытия в UI.
type LogLine struct {
	Time      string         `json:"time"`
	Level     string         `json:"level"`
	Component string         `json:"component"`
	Msg       string         `json:"msg"`
	Fields    map[string]any `json:"fields,omitempty"`
	Raw       string         `json:"raw"`
}

// List — GET /api/logs: фильтр component/level/q, пагинация, новые сверху.
func (a *API) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	component := strings.TrimSpace(q.Get("component"))
	level := strings.ToLower(strings.TrimSpace(q.Get("level")))
	search := strings.TrimSpace(q.Get("q"))
	limit, offset := ParseLimitOffset(q.Get("limit"), q.Get("offset"), 100, 0, 1000)

	path := a.logPath()
	if path == "" {
		httpx.WriteJSON(w, map[string]any{"total": 0, "lines": []any{}, "filters": map[string]any{
			"component": component, "level": level, "q": search, "limit": limit, "offset": offset,
		}})
		return
	}
	lines, err := readLogLines(path)
	if err != nil {
		http.Error(w, `{"error":"log_read_failed"}`, http.StatusInternalServerError)
		return
	}
	// фильтр
	filtered := make([]LogLine, 0, len(lines))
	for _, l := range lines {
		if level != "" && l.Level != level {
			continue
		}
		if component != "" && !strings.EqualFold(l.Component, component) {
			continue
		}
		if search != "" {
			hay := l.Msg + " " + l.Component + " " + l.Raw
			if !strings.Contains(strings.ToLower(hay), strings.ToLower(search)) {
				continue
			}
		}
		filtered = append(filtered, l)
	}
	// новые сверху: файл хронологический, переворачиваем.
	for i, j := 0, len(filtered)-1; i < j; i, j = i+1, j-1 {
		filtered[i], filtered[j] = filtered[j], filtered[i]
	}
	total := len(filtered)
	// R-16: клампим offset ДО арифметики offset+limit, иначе при offset≈MaxInt
	// end переполняется в отрицательное и filtered[offset:end] паникует
	// (slice bounds out of range). ParseLimitOffset уже держит limit≤1000 и
	// offset≥0; здесь добиваем верхнюю границу offset по длине среза.
	if offset > total {
		offset = total
	}
	if offset < 0 {
		offset = 0
	}
	end := offset + limit
	if end < offset { // защита от переполнения int
		end = offset
	}
	if end > total {
		end = total
	}
	page := filtered[offset:end]
	if page == nil {
		page = []LogLine{}
	}
	httpx.WriteJSON(w, map[string]any{
		"total": total,
		"lines": page,
		"filters": map[string]any{
			"component": component, "level": level, "q": search, "limit": limit, "offset": offset,
		},
	})
}

// Download — GET /api/logs/download: отдаёт текущий файл (Content-Disposition).
func (a *API) Download(w http.ResponseWriter, r *http.Request) {
	path := a.logPath()
	if path == "" {
		http.Error(w, `{"error":"log_file_unavailable"}`, http.StatusNotFound)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, `{"error":"log_open_failed"}`, http.StatusInternalServerError)
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="panel.log"`)
	if st != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	}
	// копируем потоково — файл может быть большим.
	io.Copy(w, f) //nolint:errcheck — ответ уже начался
}

// Events — GET /api/events: фильтр kind/severity/q, пагинация, новые сверху.
func (a *API) Events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := strings.TrimSpace(q.Get("kind"))
	severity := strings.ToLower(strings.TrimSpace(q.Get("severity")))
	search := strings.TrimSpace(q.Get("q"))
	limit, offset := ParseLimitOffset(q.Get("limit"), q.Get("offset"), 50, 0, 500)

	var args []any
	where := "1=1"
	if kind != "" {
		where += " AND kind=?"
		args = append(args, kind)
	}
	if severity != "" {
		where += " AND severity=?"
		args = append(args, severity)
	}
	// R-15: q применяется в SQL LIKE ДО пагинации — и для COUNT, и для SELECT.
	// Раньше q-фильтр делался в Go после LIMIT/OFFSET → total раздут (COUNT не
	// учитывал q), а страница могла оказаться пустой (needle вытеснен за LIMIT).
	// Теперь один набор условий для обоих запросов: total соответствует числу
	// совпадений, страница всегда заполнена из правильного окна.
	if search != "" {
		where += " AND (message LIKE ? OR kind LIKE ? OR meta LIKE ?)"
		pat := "%" + search + "%"
		args = append(args, pat, pat, pat)
	}
	// total
	var total int64
	countArgs := append([]any{}, args...)
	if err := a.Store.DB().QueryRow("SELECT COUNT(*) FROM events WHERE "+where, countArgs...).Scan(&total); err != nil {
		http.Error(w, `{"error":"db_error"}`, http.StatusInternalServerError)
		return
	}
	// выборка (новые сверху по id DESC — ts может совпадать).
	listArgs := append([]any{}, args...)
	listArgs = append(listArgs, limit, offset)
	rows, err := a.Store.DB().Query(
		"SELECT id,ts,kind,severity,message,meta FROM events WHERE "+where+
			" ORDER BY id DESC LIMIT ? OFFSET ?", listArgs...)
	if err != nil {
		http.Error(w, `{"error":"db_error"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	type eventRow struct {
		ID       int64  `json:"id"`
		TS       int64  `json:"ts"`
		Time     string `json:"time"`
		Kind     string `json:"kind"`
		Severity string `json:"severity"`
		Message  string `json:"message"`
		Meta     string `json:"meta"`
	}
	out := []eventRow{}
	for rows.Next() {
		var er eventRow
		if err := rows.Scan(&er.ID, &er.TS, &er.Kind, &er.Severity, &er.Message, &er.Meta); err != nil {
			http.Error(w, `{"error":"scan_error"}`, http.StatusInternalServerError)
			return
		}
		er.Time = time.Unix(er.TS, 0).UTC().Format(time.RFC3339)
		out = append(out, er)
	}
	// q фильтруется в SQL (см. WHERE выше), отдельный пост-фильтр не нужен.
	httpx.WriteJSON(w, map[string]any{
		"total":  total,
		"events": out,
		"filters": map[string]any{"kind": kind, "severity": severity, "q": search,
			"limit": limit, "offset": offset},
	})
}

// ParseLimitOffset — разбор limit/offset с дефолтами и потолком.
// Экспортирован: тем же контрактом пользуются другие домены при переезде.
func ParseLimitOffset(lStr, oStr string, defLimit, defOffset, maxLimit int) (int, int) {
	limit := defLimit
	offset := defOffset
	if lStr != "" {
		if v, err := strconv.Atoi(lStr); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if oStr != "" {
		if v, err := strconv.Atoi(oStr); err == nil && v >= 0 {
			offset = v
		}
	}
	return limit, offset
}

// readLogLines — читает panel.log построчно, парсит JSON, возвращает хронологический порядок.
func readLogLines(path string) ([]LogLine, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []LogLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		raw := sc.Text()
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			// не JSON — пропускаем (старые текстовые строки), сохраняем как msg.
			out = append(out, LogLine{Msg: raw, Raw: raw})
			continue
		}
		l := LogLine{Raw: raw}
		if v, ok := obj["time"].(string); ok {
			l.Time = v
		}
		if v, ok := obj["level"].(string); ok {
			l.Level = strings.ToLower(v)
		}
		if v, ok := obj["component"].(string); ok {
			l.Component = v
		}
		if v, ok := obj["msg"].(string); ok {
			l.Msg = v
		}
		// остальные поля → fields (для раскрытия в UI).
		fl := make(map[string]any)
		for k, val := range obj {
			if k == "time" || k == "level" || k == "component" || k == "msg" {
				continue
			}
			fl[k] = val
		}
		if len(fl) > 0 {
			l.Fields = fl
		}
		out = append(out, l)
	}
	return out, sc.Err()
}