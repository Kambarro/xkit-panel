package api

// logs.go — HTTP-слой логов и событий. Логика (парсинг panel.log, фильтры,
// пагинация, SQL по events) вынесена в internal/logsapi (этап 1.4); здесь —
// тонкие методы Server, чтобы таблица маршрутов и тесты не менялись.
//
// Эндпоинты:
//   - GET /api/logs?component=&level=&q=&limit=&offset= → {total,lines,filters};
//   - GET /api/logs/download → текущий panel.log (attachment);
//   - GET /api/events?kind=&severity=&q=&limit=&offset= → {total,events,filters}.
//
// read-ключу чтение и скачивание логов разрешены (оба GET проходят scope-read).

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/logsapi"
)

// logLine — alias для тестов и внутренних потребителей api.
type logLine = logsapi.LogLine

// logsAPI собирает домен на текущее состояние Server (путь лога может меняться
// через SetLogFile, поэтому передаём accessor, а не значение).
func (s *Server) logsAPI() *logsapi.API {
	return logsapi.New(s.store, func() string { return s.logFile })
}

// logsList — GET /api/logs.
func (s *Server) logsList(w http.ResponseWriter, r *http.Request) {
	s.logsAPI().List(w, r)
}

// logsDownload — GET /api/logs/download.
func (s *Server) logsDownload(w http.ResponseWriter, r *http.Request) {
	s.logsAPI().Download(w, r)
}

// eventsList — GET /api/events.
func (s *Server) eventsList(w http.ResponseWriter, r *http.Request) {
	s.logsAPI().Events(w, r)
}