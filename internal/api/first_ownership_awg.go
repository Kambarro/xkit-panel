package api

import (
	"context"
	"encoding/json"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func firstPeerStamp(p *store.AWGPeer) string {
	if p == nil {
		return ""
	}
	// The peer's public JSON deliberately omits both secrets.
	return firstStamp([]any{p, p.PrivateKey, p.PresharedKey})
}

// Only the empty migration seed is available for a first start. An old
// AWGStarted flag alone never grants control of an existing listener.
func (s *Server) firstAWGLocked(state setupProgress) *store.AWGServer {
	cfg, err := s.store.GetAWGServer()
	if err != nil || cfg.Enabled != state.AWGStarted {
		return nil
	}
	peer, err := s.store.GetAWGPeer(firstEmail)
	if err != nil || firstPeerStamp(peer) != state.Profiles["peer"] {
		return nil
	}
	if stamp := state.Profiles["amnezia"]; stamp != "" {
		if stamp != firstStamp(cfg) {
			return nil
		}
	} else if *cfg != (store.AWGServer{Port: 443, Iface: "awg0", Subnet: "10.8.1.0/24", Params: "{}", DNS: "1.1.1.1"}) || peer != nil {
		return nil
	}
	srv := s.awgMu.srv
	if cfg.Enabled {
		if !cfg.Managed || s.awgMu.managed == nil || srv == nil || !srv.Running() || srv.PubKey() != cfg.PublicKey || srv.Port() != cfg.Port {
			return nil
		}
	} else if srv != nil || s.awgMu.managed != nil {
		return nil
	}
	return cfg
}

// SOCKS has no dynamic user manager. Compare the live loopback listener
// with the bridge's current endpoint and credentials, never the tag alone.
func (s *Server) firstAWGLive(ctx context.Context, state setupProgress, cl *store.Client) bool {
	check, err := xray.Dial(s.xray.Addr())
	if err != nil {
		return false
	}
	defer check.Close()
	live := firstLiveInbounds(ctx, check.Handler)[xray.ManagedAWGInboundTag]
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	if cfg := s.firstAWGLocked(state); cfg == nil || !cfg.Enabled {
		return false
	}
	if _, ok := s.AWGPeerBySubID(cl.SubID); !ok {
		return false
	}
	m := s.awgMu.managed
	want := xray.ManagedAWGSOCKSInbound(m.upstream, m.password, []string{cl.Email})
	return firstInboundMatches(live, marshalJSONLogged(want))
}

// Hold the same lock as awgEnable across comparison and change: calling
// the HTTP handler after unlocking would allow a manual start in between.
func (s *Server) setFirstAWG(ctx context.Context, state *setupProgress, on bool) bool {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	old := s.firstAWGLocked(*state)
	if old == nil {
		return false
	}
	if old.Enabled == on {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, managedAWGTimeout)
	defer cancel()
	cfg := *old
	cfg.Enabled, cfg.Managed = on, true
	if on {
		if s.ctrl == nil {
			return false
		}
		var params amnezia.AWGParams
		if cfg.PrivateKey == "" {
			var err error
			params, err = amnezia.GenParams()
			if err != nil {
				return false
			}
			cfg.Params = store.AWGParamsJSON(params)
			cfg.PrivateKey, cfg.PublicKey, err = amnezia.GenKeyPair()
			if err != nil {
				return false
			}
		} else if json.Unmarshal([]byte(cfg.Params), &params) != nil {
			return false
		}
		// Routing reads the desired mode from SQLite before opening the socket.
		if s.store.SaveAWGServer(cfg) != nil {
			return false
		}
		if err := s.startAWGServerLocked(ctx, cfg, params); err != nil {
			if got, e := s.store.GetAWGServer(); e == nil && *got == cfg {
				if e := s.store.SaveAWGServer(*old); e != nil {
					s.store.AddEvent("amnezia", "error", "Не удалось вернуть настройки AWG", "{}")
				}
			}
			s.store.AddEvent("amnezia", "error", "AWG не запущен: "+err.Error(), "{}")
			return false
		}
	} else {
		s.stopAWGServerLocked(*old)
		if s.store.SaveAWGServer(cfg) != nil {
			return false
		}
	}
	s.syncFirewall()
	live, err := s.xray.HasInboundTag(ctx, xray.ManagedAWGInboundTag)
	if err != nil || live != on {
		return false
	}
	state.AWGStarted = on
	state.Profiles["amnezia"] = firstStamp(&cfg)
	return s.firstAWGLocked(*state) != nil && s.saveProgress(*state) == nil
}

func (s *Server) firstAWGPeer(ctx context.Context, state *setupProgress, cl *store.Client) bool {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	cfg := s.firstAWGLocked(*state)
	if cfg == nil {
		return false
	}
	p, err := s.ensureAWGPeerLocked(ctx, *cfg, *cl)
	if err != nil || p == nil || !p.Enabled {
		return false
	}
	state.Profiles["peer"] = firstPeerStamp(p)
	return s.firstAWGLocked(*state) != nil && s.saveProgress(*state) == nil
}
