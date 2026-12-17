package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/routing"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Bound concurrent snapshot compilation; never take the routing writer lock.
var traceSlot = make(chan struct{}, 1)

func traceTarget(raw string) string {
	v := strings.TrimSpace(raw)
	if ip, err := netip.ParseAddr(v); err == nil {
		if ip.Zone() != "" {
			return ""
		}
		return ip.Unmap().String()
	}
	if strings.Trim(v, "0123456789.") == "" {
		return ""
	}
	a, err := routing.ValidateAlwaysRules(routing.AlwaysRules{DirectDomains: []string{v}})
	if err != nil || len(a.DirectDomains) != 1 || len(a.DirectDomains[0]) > 253 {
		return ""
	}
	return a.DirectDomains[0]
}
func (s *Server) routeTrace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q struct {
		Email   string `json:"email"`
		Target  string `json:"target"`
		Network string `json:"network"`
		Port    uint16 `json:"port"`
	}
	q.Network = "tcp"
	q.Port = 443
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || len(q.Email) > 254 || (q.Email != "" && strings.TrimSpace(q.Email) == "") || q.Port == 0 || (q.Network != "tcp" && q.Network != "udp") || strings.ContainsAny(q.Email, "\r\n\x00") {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	target := traceTarget(q.Target)
	if target == "" {
		http.Error(w, "invalid target", http.StatusBadRequest)
		return
	}
	select {
	case traceSlot <- struct{}{}:
		defer func() { <-traceSlot }()
	default:
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	fail := func() { http.Error(w, "route unavailable", http.StatusServiceUnavailable) }
	var country, mode string
	var ads *int
	if q.Email != "" {
		err := s.store.DB().QueryRowContext(ctx, `SELECT country,ads_block FROM clients WHERE email=? AND enabled=1`, q.Email).Scan(&country, &ads)
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "client unavailable", http.StatusNotFound)
			return
		}
		if err != nil {
			fail()
			return
		}
	}
	if err := s.store.DB().QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM settings WHERE key='routing_mode'),'')`).Scan(&mode); err != nil {
		fail()
		return
	}
	switch mode {
	case "":
		mode = "auto"
	case "solo", "ru-direct", "antifilter":
	default:
		mode = "unknown"
	}
	if s.ctrl == nil {
		fail()
		return
	}
	result, err := s.ctrl.TracePacket(ctx, q.Email, target, q.Network, q.Port)
	if err != nil || ctx.Err() != nil {
		fail()
		return
	}
	pool, err := s.ctrl.TracePool(ctx, country, result.Live)
	if err != nil || ctx.Err() != nil {
		fail()
		return
	}
	// The manifest describes the build, not which individual list matched.
	var sources any
	var proof []string
	if mode == "antifilter" {
		state, e := s.store.AntifilterStateCheckedContext(ctx)
		if e == nil {
			var names []string
			switch state.Source {
			case "fallback":
				names = []string{"runetfreedom/GeoIP"}
			case "live", "cache":
				for _, v := range state.Sources {
					switch v {
					case "ipresolve", "subnet", "community", "allyouneed":
						names = append(names, v+".lst")
					}
				}
			}
			if ip, err := netip.ParseAddr(target); err == nil && s.afMgr != nil && len(names) > 0 && state.Source != "fallback" {
				hits, err := s.afMgr.TraceSources(ctx, state, ip)
				if err == nil {
					proof = append([]string{}, hits...)
				}
			}
			sources = map[string]any{"ip": names, "matches": proof, "prefixes": state.PrefixCount, "domains": state.Domains, "stale": state.Stale, "error": state.Error != "", "cached": state.Source == "cache"}
		}
	}
	if ctx.Err() != nil {
		fail()
		return
	}
	httpx.WriteJSON(w, map[string]any{"pool": pool, "sources": sources, "client": q.Email, "target": target, "mode": mode, "network": q.Network, "port": q.Port, "country": country, "ads_block": ads, "master": result})
}
