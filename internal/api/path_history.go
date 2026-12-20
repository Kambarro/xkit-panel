package api

import (
	"encoding/json"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/pathpolicy"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// Old records and new survey reports use different protocol names.
func canonicalTransport(tr string) tunnel.Transport {
	switch tr {
	case "reality", "tcp":
		return tunnel.TCPReality
	case "xhttp":
		return tunnel.XHTTPReality
	case "ws":
		return tunnel.WSTLS
	case "grpc":
		return tunnel.GRPCTLS
	case "hy2":
		return tunnel.Hysteria2
	}
	return tunnel.Transport(tr)
}

// A single bounded settings entry per node keeps rollback to older schemas safe.
// A different endpoint, protocol or source invalidates the previous window.
type familyWindow struct {
	Master, Node string
	History      pathpolicy.Window
}
type pathHistory struct {
	Host, Transport string
	Port            int
	IPv4, IPv6      familyWindow
}

func (h *pathHistory) family(key string) *familyWindow {
	if key == "ipv6" {
		return &h.IPv6
	}
	return &h.IPv4
}
func familyAddress(paths nodesapi.NodePaths, key string) nodesapi.AddressPath {
	if key == "ipv6" {
		return paths.IPv6
	}
	return paths.IPv4
}
func historyKey(id string) string { return "node_quality_paths_v1:" + id }
func (s *Server) history(n store.Node, slot *pathSlot) *pathHistory {
	if slot.history == nil {
		var saved pathHistory
		if raw := s.store.GetSetting(historyKey(n.ID), ""); len(raw) < 16384 && json.Unmarshal([]byte(raw), &saved) == nil {
			slot.history = &saved
		}
	}
	h := slot.history
	if h == nil || h.Host != n.Host || h.Transport != n.Tunnel || h.Port != n.Port {
		slot.policy.ResetConfirmations()
		h = &pathHistory{Host: n.Host, Transport: n.Tunnel, Port: n.Port}
		slot.history = h
	}
	// GET refreshes the same inventory as the monitor. Neither side of a
	// comparison may carry confirmations across a change or an unknown pair.
	for _, family := range []string{"ipv4", "ipv6"} {
		p := familyAddress(slot.paths, family)
		f := h.family(family)
		changed := f.Node != p.Node || f.Master != p.Master
		if changed || pathIP(slot.paths, family) == "" || p.Master == "" {
			slot.policy.ResetConfirmations()
		}
		if changed {
			*f = familyWindow{Master: p.Master, Node: p.Node}
		}
	}
	return h
}
func (s *Server) pathQuality(n store.Node, slot *pathSlot, now time.Time) map[string]pathpolicy.Quality {
	h := s.history(n, slot)
	out := map[string]pathpolicy.Quality{"ipv4": h.IPv4.History.Summary(now), "ipv6": h.IPv6.History.Summary(now)}
	// Only the latest manual comparison for this exact pair supplies throughput.
	var rep nodesapi.SurveyReport
	if json.Unmarshal([]byte(s.store.GetSetting("survey_"+n.ID, "")), &rep) != nil || rep.NodeID != n.ID || !rep.Done || !rep.Isolated || rep.Error != "" || rep.FinishedAt > now.Unix() || rep.FinishedAt < now.Add(-15*time.Minute).Unix() {
		return out
	}
	for _, r := range rep.Results {
		if !r.OK || r.Skipped || canonicalTransport(r.Transport) != canonicalTransport(n.Tunnel) || r.DownloadMbps <= 0 || (r.Family != "ipv4" && r.Family != "ipv6") {
			continue
		}
		p, measured := familyAddress(slot.paths, r.Family), familyAddress(rep.Paths, r.Family)
		if p.Node == "" || p.Master == "" || p.Node != measured.Node || p.Master != measured.Master {
			continue
		}
		q := out[r.Family]
		q.Mbps = r.DownloadMbps
		q.SurveyRTT = r.RTTMs
		out[r.Family] = q
	}
	return out
}
func (s *Server) saveHistory(n store.Node, h *pathHistory) {
	b, e := json.Marshal(h)
	if e == nil {
		e = s.store.SetSetting(historyKey(n.ID), string(b))
	}
	if e != nil {
		s.pathEvent(n.ID, "warn", "Не удалось сохранить статистику маршрута")
	}
}
