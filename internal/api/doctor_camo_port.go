package api

import (
	"context"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/store"
	"slices"
	"strconv"
	"strings"
)

// A port number is a target, never evidence that a site was requested.
func doctorCoverPort(id string) int {
	raw, ok := strings.CutPrefix(id, "camo_tcp:")
	n, err := strconv.Atoi(raw)
	if !ok || err != nil || n < 1 || n > 65535 || raw != strconv.Itoa(n) {
		return 0
	}
	return n
}

func retiredCoverID(id string) bool {
	return strings.HasPrefix(id, "camo_legacy") || strings.HasPrefix(id, "camo_tcp") && doctorCoverPort(id) == 0
}

func isHY2SiteInput(ib *store.Inbound) bool {
	return ib != nil && (ib.Protocol == "hysteria2" || ib.Protocol == "hysteria")
}

func (s *Server) doctorCoverChecks(ctx context.Context) []DoctorCheck {
	sites, err := s.readCovers()
	if err != nil {
		return []DoctorCheck{{ID: "cover_state", Name: "Дополнительные сайты", Status: "unknown", Detail: "Не удалось прочитать настройки дополнительных сайтов"}}
	}
	rows := make([]DoctorCheck, 0, len(sites))
	for tag, rec := range sites {
		c := DoctorCheck{ID: fmt.Sprintf("camo_tcp:%d", rec.Port), Name: fmt.Sprintf("Сайт Hysteria2 · TCP %d", rec.Port), Status: "warn", Detail: "Сайт выбран, но не подтверждены настройки или работа входа"}
		plan := s.coverPlan(ctx, tag, sites)
		switch plan.State {
		case "ready":
			c.Status, c.Detail = "ok", "Дополнительный сайт отвечает локально. Доступ из интернета не проверялся"
		case "missing":
			c.Detail = "Сайт отвечает локально, но в UFW нет разрешения для его TCP-порта"
			if plan.canRepair() && s.coverExpert() {
				c.Fixable, c.FixLabel, c.Stamp = true, "Открыть порт", plan.stamp()
			}
		case "unknown":
			if ctx.Err() != nil {
				c.Status = "unknown"
			}
			if plan.Web == "ready" && plan.Live {
				c.Detail = "Не подтверждён доступ к дополнительному сайту через UFW"
			}
		}
		rows = append(rows, c)
	}
	slices.SortFunc(rows, func(a, b DoctorCheck) int { return doctorCoverPort(a.ID) - doctorCoverPort(b.ID) })
	// A legacy wildcard may also serve the panel and subscriptions. Never
	// offer to open it. Its optional removal belongs in owner settings only.
	if legacy := s.coverPlan(ctx, "", sites); legacy.State == "legacy" && legacy.Available {
		rows = append(rows, DoctorCheck{ID: "camo_legacy:8443", Name: "Дополнительный HTTPS · TCP 8443", Status: "info", Detail: "Старое правило XKIT разрешает TCP 8443. Проверьте, нужен ли дополнительный вход"})
	}
	return rows
}

// Called only by the owner-confirmed maintenance job, already under .restore.lock.
func (s *Server) repairCover(ctx context.Context, port int, stamp string) error {
	if !s.inboundRepair.TryLock() {
		return errCoverChanged
	}
	defer s.inboundRepair.Unlock()
	sites, err := s.readCovers()
	if err != nil || !s.coverExpert() {
		return errCoverChanged
	}
	for tag, rec := range sites {
		if rec.Port != port {
			continue
		}
		p := s.coverPlan(ctx, tag, sites)
		if !p.canRepair() || p.stamp() != stamp || ctx.Err() != nil {
			return errCoverChanged
		}
		return s.openCoverRule(ctx, sites, p)
	}
	return errCoverChanged
}
