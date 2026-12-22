package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

var firstOptional = [...]string{"xhttp", "hysteria2"}

// The draft holds digests, not private keys, paths or client credentials.
func firstStamp(config any) string {
	return fmt.Sprintf("%x", sha256.Sum256(marshalJSONLogged(config)))
}

func (s *Server) ownsFirstProfiles(state setupProgress) bool {
	for _, id := range firstOptional {
		ib, err := s.store.GetInbound(firstTag(id))
		if err != nil || !state.matchesFirstProfile(id, ib) {
			return false
		}
	}
	return true
}

func (state setupProgress) matchesFirstProfile(id string, ib *store.Inbound) bool {
	if ib == nil {
		return state.Profiles[id] == ""
	}
	return state.Profiles[id] == firstStamp(ib)
}

func firstLiveInbounds(ctx context.Context, h proxycmd.HandlerServiceClient) map[string]*core.InboundHandlerConfig {
	resp, err := h.ListInbounds(ctx, &proxycmd.ListInboundsRequest{})
	if err != nil {
		return nil
	}
	live := make(map[string]*core.InboundHandlerConfig)
	for _, cfg := range resp.GetInbounds() {
		live[cfg.GetTag()] = cfg
	}
	return live
}

// A matching tag alone doesn't identify the running listener.
func firstInboundMatches(got *core.InboundHandlerConfig, data []byte) bool {
	var cfg conf.InboundDetourConfig
	if got == nil || json.Unmarshal(data, &cfg) != nil {
		return false
	}
	want, err := cfg.Build()
	return err == nil && proto.Equal(want, got)
}

func (s *Server) firstProfilesLive(ctx context.Context, state setupProgress, h proxycmd.HandlerServiceClient) bool {
	live := firstLiveInbounds(ctx, h)
	if live == nil || (live[xray.ManagedAWGInboundTag] != nil) != state.AWGStarted {
		return false
	}
	for _, id := range firstOptional {
		ib, err := s.store.GetInbound(firstTag(id))
		if err != nil || !state.matchesFirstProfile(id, ib) {
			return false
		}
		got := live[firstTag(id)]
		if ib == nil || !ib.Enabled {
			if got != nil {
				return false
			}
			continue
		}
		if !firstInboundMatches(got, []byte(buildInboundJSON(*ib))) {
			return false
		}
	}
	return true
}

const firstHy2Next = "hysteria2.next"

// A retry may find either side of the recorded transition, never a third
// configuration. Pin one snapshot before rechecking ownership and Xray.
func (s *Server) resumeFirstHy2(state *setupProgress) bool {
	next := state.Profiles[firstHy2Next]
	if next == "" {
		return true
	}
	ib, err := s.store.GetInbound(firstTag("hysteria2"))
	if err != nil || ib == nil {
		return false
	}
	stamp := firstStamp(ib)
	if stamp != state.Profiles["hysteria2"] && stamp != next {
		return false
	}
	state.Profiles["hysteria2"] = stamp
	delete(state.Profiles, firstHy2Next)
	return true
}

// Predict the only changes that syncHysteria2Access is allowed to persist.
func (s *Server) firstHy2Access(ib *store.Inbound, cl *store.Client) {
	normalizeHysteria2(ib, s.domain)
	var users []hy2User
	if cl != nil {
		users = append(users, hy2User{Email: cl.Email, UUID: cl.UUID})
	}
	ib.Settings = string(marshalJSONLogged(map[string]any{"version": 2, "clients": hysteria2Clients(users)}))
}

func (s *Server) setFirstProfile(r *http.Request, state *setupProgress, h proxycmd.HandlerServiceClient, id string, on bool) bool {
	tag := firstTag(id)
	ib, err := s.store.GetInbound(tag)
	if err != nil || !state.matchesFirstProfile(id, ib) {
		return false
	}
	if ib == nil {
		if !on {
			return true
		}
		created, errs := s.applyProtocolPresets(r, []string{id}, "")
		if len(errs) != 0 || !slices.Contains(created, id) {
			return false // an idempotent skip is not proof of creation
		}
		ib, err = s.store.GetInbound(tag)
		if err != nil || ib == nil || !ib.Enabled || !ib.InSub {
			return false
		}
	} else if ib.Enabled != on {
		if on && id == "hysteria2" {
			cl, err := s.store.GetClient(firstEmail)
			if err != nil || cl != nil && clientStamp(cl) != state.Owner {
				return false
			}
			s.firstHy2Access(ib, cl)
		}
		body := fmt.Sprintf(`{"tag":%q,"enabled":%t}`, tag, on)
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "/api/inbounds/toggle", stringReader(body))
		if err != nil {
			return false
		}
		rec := &captureWriter{header: http.Header{}}
		s.toggleInbound(rec, req)
		if rec.status != http.StatusOK || s.store.SetInboundInSub(tag, on) != nil {
			return false
		}
		ib.Enabled, ib.InSub = on, on
	} else {
		return ib.InSub == on
	}
	state.Profiles[id] = firstStamp(ib)
	return s.firstProfilesLive(r.Context(), *state, h) && s.saveProgress(*state) == nil
}
