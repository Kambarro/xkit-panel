package api

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/kambarro/xkit-panel/internal/balancer"
)

func (s *Server) fleetRoutesReady(ctx context.Context) bool {
	ctrl := s.ctrl
	if ctrl == nil {
		ctrl = balancer.NewController(s.store, s.xray)
	}
	missing, err := ctrl.RulesMissingChecked(ctx)
	return err == nil && !missing
}

func (s *Server) fleetAccessReady(ctx context.Context) bool {
	ibs, err := s.store.AllInbounds()
	if err != nil {
		return false
	}
	want := make(map[string]map[string]string)
	for _, ib := range ibs {
		if ib.Enabled && ib.Tag != "api-in" && ib.Tag != "api" && (userProto(ib.Protocol) || ib.Protocol == "hysteria") {
			want[ib.Tag] = make(map[string]string)
		}
	}
	if !s.fleetReadAccess(ctx, want) {
		return false
	}
	for _, ib := range ibs {
		users, ok := want[ib.Tag]
		if !ok {
			continue
		}
		if !s.xray.HasInboundAccounts(ctx, ib.Tag, ib.Protocol, inboundRestoreFlow(ib), users) {
			return false
		}
		if (ib.Protocol == "hysteria2" || ib.Protocol == "hysteria") && !fleetHy2AuthReady(ib.Settings, users) {
			return false
		}
	}
	return true
}

// Recreating Hy2 can succeed before persistence fails. A saved auth in the
// subscription overrides the UUID even when the running core has the new UUID.
func fleetHy2AuthReady(settings string, users map[string]string) bool {
	if settings == "" || len(users) == 0 {
		return true
	}
	var cfg struct {
		Clients []struct{ Email, Auth, Password string }
	}
	if json.Unmarshal([]byte(settings), &cfg) != nil {
		return false
	}
	for _, cl := range cfg.Clients {
		auth := cl.Auth
		if auth == "" {
			auth = cl.Password
		}
		if uuid, ok := users[cl.Email]; ok && auth != "" && auth != uuid {
			return false
		}
	}
	return true
}

// EffectiveProtocols ignores read errors. Here an unreadable policy must not
// silently exempt a client from verification. Keep client > squad > all.
func (s *Server) fleetReadAccess(ctx context.Context, want map[string]map[string]string) bool {
	rows, err := s.store.DB().QueryContext(ctx, `SELECT c.email,c.uuid,c.protocols,c.squad_id,coalesce(s.inbounds,'')
		FROM clients c LEFT JOIN squads s ON s.id=c.squad_id WHERE c.enabled=1`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var email, uuid, own, squad, group string
		if rows.Scan(&email, &uuid, &own, &squad, &group) != nil {
			return false
		}
		var tags []string
		if own != "" && json.Unmarshal([]byte(own), &tags) != nil {
			return false
		}
		if tags == nil && squad != "" {
			if json.Unmarshal([]byte(group), &tags) != nil {
				return false
			}
			if len(tags) == 0 {
				tags = nil
			}
		}
		for tag, users := range want {
			if tags == nil || slices.Contains(tags, tag) {
				users[email] = uuid
			}
		}
	}
	return rows.Err() == nil
}
