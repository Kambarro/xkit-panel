package api

import (
	"context"
	"encoding/json/v2"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

type dnsPathReport struct {
	State   string         `json:"state"`
	Entries []dnsPathEntry `json:"entries"`
	Reason  string         `json:"reason,omitempty"`
}

func (s *Server) nodeDNSPath(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSOwner(w, r) {
		return
	}
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if r.URL.RawQuery != "" || json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 1024), &req, json.RejectUnknownMembers(true)) != nil || req.ID == "" || strings.TrimSpace(req.ID) != req.ID || req.Action != "refresh" && req.Action != "status" {
		http.Error(w, "Нужны id ноды и действие status или refresh", 400)
		return
	}
	report := dnsPathReport{State: "unavailable", Entries: []dnsPathEntry{}}
	fail := func(code int, reason string) {
		report.Reason = reason
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		writeJSON(w, report)
	}
	if s.getNode(req.ID) == nil {
		fail(404, "Нода не найдена")
		return
	}
	slot := s.pathSlot(req.ID)
	if !slot.mu.TryLock() {
		fail(409, "Маршрут занят проверкой")
		return
	}
	defer slot.mu.Unlock()
	n := s.pathNode(req.ID)
	pref, err := s.preference(req.ID)
	if n == nil || err != nil {
		fail(503, "Не удалось прочитать параметры ноды")
		return
	}
	if pref.Mode == "legacy" || n.Tunnel == "awg" || canonicalTransport(n.Tunnel) == tunnel.GRPCTLS || !n.Enabled {
		slot.dns = dnsPathCache{}
		report.State = "disabled"
		fail(200, "Кеш доступен только для включённой ноды с явно выбранным поддерживаемым путём Xray")
		return
	}
	if _, err := netip.ParseAddr(n.Host); err == nil {
		slot.dns = dnsPathCache{}
		report.State = "disabled"
		fail(200, "У ноды задан числовой адрес")
		return
	}
	if pref.Host != n.Host || pref.Port != n.Port || pref.Transport != n.Tunnel {
		slot.dns = dnsPathCache{}
		fail(200, "Параметры ноды изменились, проверьте выбор пути")
		return
	}
	job := lookupApplyJob(n.ID)
	if state, _, _, _ := applyJobStatus(n.ID); state == "pending" {
		fail(409, "Настройки ноды меняются")
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 12*time.Second)
	defer stop()
	if req.Action == "refresh" {
		unlock, e := s.nodesAPI().LockNodeChange(n.ID)
		if e != nil {
			fail(409, "Идёт обслуживание ноды")
			return
		}
		defer unlock()
		if nodesapi.SurveyRunning(n.ID) || !s.store.NodeTrafficAllowed(ctx, n.ID, n.Host, n.SSHPort) {
			fail(409, "Проверка сейчас недоступна")
			return
		}
	}
	d, err := s.beginDNSPath(ctx, slot, *n, pref, pref.Mode)
	if err != nil {
		fail(200, "Не подтверждено соответствие туннеля настройкам ноды")
		return
	}
	if req.Action == "refresh" {
		d.refresh(ctx)
		if lookupApplyJob(n.ID) != job || !d.current(ctx) || nodesapi.SurveyRunning(n.ID) {
			slot.dns = dnsPathCache{}
			fail(409, "Проверка прервана или параметры ноды изменились")
			return
		}
	}
	report.State = "empty"
	now := time.Now()
	for _, family := range []string{"ipv4", "ipv6"} {
		entry, ok := slot.dns.entries[family]
		if !ok {
			continue
		}
		if entry.valid(now) {
			report.Entries = append(report.Entries, entry)
		} else {
			report.State = "expired"
		}
	}
	switch {
	case len(report.Entries) > 0:
		report.State = "ready"
		active := slot.dns.entries[slot.active]
		if slot.endpoint != "" && (active.IP != slot.endpoint || !active.valid(now)) {
			report.Reason = "Подтверждён другой адрес, не действующий путь. Автоматической смены при обновлении нет"
		} else if slot.dns.reason != "" {
			report.Reason = "Не все адреса удалось обновить. Показаны только действующие подтверждения"
		}
	case report.State == "expired":
		report.Reason = "Срок подтверждения истёк. Обновите адреса ноды"
	case slot.dns.reason != "":
		report.State = "unavailable"
		report.Reason = slot.dns.reason
	default:
		report.Reason = "Адреса ещё не подтверждены"
	}
	writeJSON(w, report)
}

// Probe a bounded subset, preferring the exact active address. Unlike
// selectPath this never discovers via SSH, installs, or records health.
func (d *dnsPathRun) refresh(ctx context.Context) {
	for _, family := range []string{"ipv4", "ipv6"} {
		if d.mode != "auto" && d.mode != "optimal" && d.mode != family {
			continue
		}
		answers := d.lookup(ctx, family)
		if len(answers) == 0 {
			d.slot.dns.reason = errDNSPath.Error()
			continue
		}
		preferred := pathIP(d.slot.paths, family)
		if family == d.slot.active {
			preferred = d.slot.endpoint
		}
		ips := slices.Sorted(maps.Keys(answers))
		if i := slices.Index(ips, preferred); i > 0 {
			ips[0], ips[i] = ips[i], ips[0]
		}
		for i, ip := range ips {
			if i >= 2 || ctx.Err() != nil {
				break
			}
			attempt, stop := context.WithTimeout(ctx, 2*time.Second)
			_, _, err := d.test(attempt, d.node, ip)
			stop()
			if err == nil {
				break
			}
		}
	}
}
