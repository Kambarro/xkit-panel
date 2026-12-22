package api

import (
	"fmt"
	"net/http"
	"strconv"
)

// Пресеты протоколов (переиспользование: мастер установки + ручное добавление галочками).
// УРОК (владелец): один вид — просто галочки, без ручного выбора транспорта/порта/ключей.
// Пресет = готовый набор protocol/network/security + авто-порт + авто-ключи.
// Создание идёт через тот же POST /api/inbounds (createInbound) — один код-путь.

type protoPreset struct {
	Protocol string
	Network  string
	Security string
	BasePort int
}

var protoPresets = map[string]protoPreset{
	"reality":    {"vless", "tcp", "reality", 443},
	"xhttp":      {"vless", "xhttp", "reality", 8444},
	"ws-tls":     {"vless", "ws", "tls", 8445},
	"hysteria2":  {"hysteria2", "udp", "tls", 8443},
	"trojan-tls": {"trojan", "tcp", "reality", 8448},
	"vmess-ws":   {"vmess", "ws", "tls", 8449},
	"ss2022":     {"shadowsocks", "tcp", "ss2022", 8450},
}

// applyProtocolPresets создаёт inbounds для выбранных пресетов (идемпотентно).
// Вызывает createInbound через внутренний ResponseRecorder — тот же код-путь что и ручное
// добавление, без дублирования логики генерации ключей/транспортов.
func (s *Server) applyProtocolPresets(r *http.Request, selected []string, realityDest string) (created []string, errs []string) {
	for _, id := range selected {
		if id == "amnezia" {
			cfg, err := s.store.GetAWGServer()
			if err != nil {
				errs = append(errs, id+": "+err.Error())
				continue
			}
			if !cfg.Enabled {
				if err := s.applyAWGPreset(r, true); err != nil {
					errs = append(errs, id+": "+err.Error())
					continue
				}
			}
			created = append(created, id)
			continue
		}
		p, ok := protoPresets[id]
		if !ok {
			errs = append(errs, "unknown preset: "+id)
			continue
		}
		tag := "preset-" + id
		if id == "reality" {
			tag = realityAnchorTag
		}
		if existing, _ := s.store.GetInbound(tag); existing != nil {
			continue // уже создан — идемпотентно
		}
		// УРОК (владелец): существующий эквивалентный протокол не дублируем
		// (напр. установочный vless-reality:443 = пресет reality).
		var cnt int
		s.store.DB().QueryRow(`SELECT COUNT(*) FROM inbounds WHERE protocol=? AND network=? AND security=?`, p.Protocol, p.Network, p.Security).Scan(&cnt)
		if cnt > 0 {
			continue
		}
		port := s.freePort(p.BasePort)
		// REALITY: если задана цель маскировки (из scan), передаём dest в createInbound.
		destPart := ""
		if realityDest != "" && (id == "reality" || id == "xhttp") {
			dest, sni, err := normalizeRealityTarget(realityDest)
			if err != nil {
				errs = append(errs, id+": "+err.Error())
				continue
			}
			destPart = `,"dest":` + strconv.Quote(dest) + `,"sni":` + strconv.Quote(sni)
		}
		body := fmt.Sprintf(`{"protocol":%q,"network":%q,"security":%q,"port":%d,"tag":%q%s}`,
			p.Protocol, p.Network, p.Security, port, tag, destPart)
		req, _ := http.NewRequestWithContext(r.Context(), "POST", "/api/inbounds", stringReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := &captureWriter{header: http.Header{}}
		s.createInbound(rec, req)
		if rec.status >= 400 {
			errs = append(errs, id+": "+rec.body.String())
			continue
		}
		created = append(created, id)
	}
	return
}

// Reuse the same managed listener and its firewall guards on Back / Retry.
func (s *Server) applyAWGPreset(r *http.Request, enabled bool) error {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "/api/amnezia/enable", stringReader(fmt.Sprintf(`{"enabled":%t}`, enabled)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	rec := &captureWriter{header: http.Header{}}
	s.awgEnable(rec, req)
	if rec.status >= 400 {
		return fmt.Errorf("%s", rec.body.String())
	}
	return nil
}

// freePort — первый свободный порт начиная с base (по inbounds БД).
func (s *Server) freePort(base int) int {
	for port := base; port < base+100; port++ {
		var cnt int
		s.store.DB().QueryRow(`SELECT COUNT(*) FROM inbounds WHERE port=?`, port).Scan(&cnt)
		if cnt == 0 {
			return port
		}
	}
	return base
}
