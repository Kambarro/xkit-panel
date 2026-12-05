package api

// reaudit_r04_r15_r16_test.go — TDD-репро для трёх дефектов волны 2-3:
//   - R-04 (High): execLogged печатает значения args в msg → утечка секретов.
//   - R-15 (Medium): eventsList применяет q-фильтр в Go ПОСЛЕ SQL LIMIT/OFFSET,
//     COUNT не учитывает q → total раздут, страница может быть пустой.
//   - R-16 (Medium): logsList: offset+limit без клампа → filtered[offset:end]
//     паникует на offset≈MaxInt.
//
// Порядок TDD: тесты кладутся первыми (RED на текущем коде), затем фикс → GREEN.
// Имена тестов фиксированы задачей.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/logx"
)

// TestR04ExecLoggedDoesNotLeakToken — execLogged не должен писать значения
// аргументов SQL в лог-файл. Синтетический токен передаётся как args[0],
// запрос гарантированно падает (БД закрыта); panel.log не должен содержать
// токен ни в msg, ни где-либо ещё.
func TestR04ExecLoggedDoesNotLeakToken(t *testing.T) {
	dir := t.TempDir()
	// Переводим глобальный логгер на файловый writer во временный каталог.
	logx.Init("info")
	if err := logx.InitFile(dir, 20, 7, "info"); err != nil {
		t.Fatal(err)
	}
	defer logx.Init("info") // восстанавливаем stderr-only после теста

	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "example.test")
	st.Close() // гарантируем ошибку Exec → сработает логирование в execLogged

	sentinel := "SYNTHETIC_REVIEW_AGENT_TOKEN_DO_NOT_USE"
	if err := srv.execLogged(`UPDATE nodes SET agent_token=? WHERE id=?`, sentinel, "none"); err == nil {
		t.Fatal("setup: ожидали ошибку закрытой БД, получили nil")
	}

	data, err := os.ReadFile(filepath.Join(dir, "panel.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), sentinel) {
		t.Fatalf("SQL failure logged plaintext agent token inside log file; msg/sanitizer leaks arg values:\n%s", string(data))
	}
}

// TestR15EventsSearchBeforePagination — q и kind/severity должны применяться
// в одном WHERE до пагинации (COUNT и SELECT). Сценарий: 1 событие с needle,
// 5 unrelated того же kind; q=needle&limit=2 → total=1, items=1.
// На сломанном коде total=6 (q не учтён в COUNT), либо items может быть 0
// (needle вытеснен за пределы LIMIT пост-фильтром).
func TestR15EventsSearchBeforePagination(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "example.test")

	if err := st.AddEvent("review", "info", "needle", "{}"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := st.AddEvent("review", "info", "unrelated", "{}"); err != nil {
			t.Fatal(err)
		}
	}

	rec := httptest.NewRecorder()
	srv.eventsList(rec, httptest.NewRequest(http.MethodGet,
		"/api/events?kind=review&q=needle&limit=2&offset=0", nil))

	var got struct {
		Total  int `json:"total"`
		Events []struct {
			Message string `json:"message"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 1 || len(got.Events) != 1 {
		t.Fatalf("q должен фильтровать ДО пагинации: total=%d items=%d want 1/1; "+
			"q применяется после SQL LIMIT или не учтён в COUNT", got.Total, len(got.Events))
	}
}

// TestR16LogsExtremeOffsetDoesNotPanic — logsList не должен паниковать на
// offset=MaxInt. filtered[offset:end] с end=offset+limit переполняется в
// отрицательное → slice bounds out of range. Клампить offset/limit ДО
// арифметики и не выходить за границы среза.
func TestR16LogsExtremeOffsetDoesNotPanic(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "example.test")
	path := filepath.Join(t.TempDir(), "panel.log")
	if err := os.WriteFile(path, []byte(`{"level":"info","msg":"one"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	srv.SetLogFile(path)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("logsList panics on offset=MaxInt: %v", r)
		}
	}()

	offset := strconv.FormatInt(int64(^uint(0)>>1), 10) // MaxInt
	rec := httptest.NewRecorder()
	srv.logsList(rec, httptest.NewRequest(http.MethodGet,
		"/api/logs?offset="+offset+"&limit=100", nil))

	// Ожидаем 200 и пустую страницу (total=1, но offset за пределами).
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d want 200 (body=%s)", rec.Code, rec.Body.String())
	}
}
