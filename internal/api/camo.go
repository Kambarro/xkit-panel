package api

// camo.go — HTTP-слой сайта-прикрытия. Логика (статус, загрузка ZIP, генерация,
// переключение root в nginx) — в internal/securityapi (этап 1.4, шаг 2.6).
//
// GET  /api/camo — статус текущего сайта
// POST /api/camo/upload — загрузка ZIP со статическим сайтом
// POST /api/camo/generate — генерация нового сайта через sitegen

import (
	"encoding/json/v2"
	"mime"
	"net/http"
)

func (s *Server) camoStatus(w http.ResponseWriter, r *http.Request) {
	s.securityAPI().CamoStatus(w, r)
}

func (s *Server) camoUpload(w http.ResponseWriter, r *http.Request) {
	s.securityAPI().CamoUpload(w, r)
}

func (s *Server) camoGenerate(w http.ResponseWriter, r *http.Request) {
	s.securityAPI().CamoGenerate(w, r)
}

func (s *Server) canPublishNodeSite(r *http.Request) bool {
	if s.auth == nil || r.Context().Value(apiKeyCtxKey{}) != nil || len(r.Header.Values("Authorization")) != 0 {
		return false
	}
	user := s.auth.User(r)
	return user != "" && user == s.auth.AdminUsername()
}

func (s *Server) camoSyncNodes(w http.ResponseWriter, r *http.Request) {
	if !s.canPublishNodeSite(r) {
		http.Error(w, "Требуется сессия администратора", 403)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 1024), &body, json.RejectUnknownMembers(true)) != nil || !body.Confirm {
		http.Error(w, "Подтвердите публикацию сайта", 400)
		return
	}
	s.nodesAPI().SyncCamoNodesHandler(w, r)
}
