package api

// camo.go — HTTP-слой сайта-прикрытия. Логика (статус, загрузка ZIP, генерация,
// переключение root в nginx) — в internal/securityapi (этап 1.4, шаг 2.6).
//
// GET  /api/camo — статус текущего сайта
// POST /api/camo/upload — загрузка ZIP со статическим сайтом
// POST /api/camo/generate — генерация нового сайта через sitegen

import (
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

func (s *Server) camoSyncNodes(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().SyncCamoNodesHandler(w, r)
}