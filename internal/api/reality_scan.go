package api

// reality_scan.go — HTTP-слой сканера целей маскировки Reality.
// Логика (асинхронный скан с прогрессом) — в internal/realityapi (шаг 2.6).

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/realityapi"
)

func (s *Server) realityAPI() *realityapi.API { return realityapi.New(s.store) }

// scanStart — POST /api/reality/scan {targets: "CIDR или список"}.
func (s *Server) scanStart(w http.ResponseWriter, r *http.Request) { s.realityAPI().ScanStart(w, r) }

// scanStatus — GET /api/reality/scan: прогресс + кандидаты.
func (s *Server) scanStatus(w http.ResponseWriter, r *http.Request) { s.realityAPI().ScanStatus(w, r) }
