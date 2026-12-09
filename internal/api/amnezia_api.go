package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sync"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
)

// AWG-менеджер: сервер живёт в процессе панели (amneziawg-go библиотека).
// SQLite = источник правды: при старте панели сервер поднимается если enabled,
// пиры восстанавливаются из БД. Ошибки не глотаются (урок XKIT).

type awgState struct {
	sync.Mutex
	srv     *amnezia.Server
	managed *managedAWG
}

// awgStatus — GET /api/amnezia: статус сервера + пиры.
func (s *Server) awgStatus(w http.ResponseWriter, r *http.Request) {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	cfg, err := s.store.GetAWGServer()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	peers, _ := s.store.AllAWGPeers()
	if peers == nil {
		peers = []store.AWGPeer{}
	}
	running := s.awgMu.srv != nil
	var params amnezia.AWGParams
	unmarshalJSONLogged([]byte(cfg.Params), &params)
	ver := params.Version
	if ver == "" {
		ver = "3.1"
	}
	writeJSON(w, map[string]any{
		"enabled": cfg.Enabled, "running": running, "managed": cfg.Managed,
		"port": cfg.Port, "iface": cfg.Iface, "subnet": cfg.Subnet,
		"public_key": cfg.PublicKey, "dns": cfg.DNS, "version": ver,
		"peers": peers, "peer_count": len(peers),
	})
}

// awgEnable changes the listener mode only when managed is explicitly provided.
func (s *Server) awgEnable(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool   `json:"enabled"`
		Port    int    `json:"port"`
		Version string `json:"version"`
		Managed *bool  `json:"managed"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		http.Error(w, "invalid AWG request", 400)
		return
	}
	if body.Port < 0 || body.Port > 65535 || (body.Version != "" && body.Version != "3.1" && body.Version != "2.0") {
		http.Error(w, "invalid AWG port or version", 400)
		return
	}
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	old, err := s.store.GetAWGServer()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	cfg := *old
	if body.Managed != nil {
		cfg.Managed = *body.Managed
	}
	if body.Port != 0 {
		cfg.Port = body.Port
	}
	cfg.Enabled = body.Enabled
	// managed — по умолчанию true (наша фишка: весь AWG-трафик через Xray).
	// Явно переданный false honoured (выключение managed).
	if body.Managed != nil {
		cfg.Managed = *body.Managed
	} else {
		cfg.Managed = true
	}
	var params amnezia.AWGParams
	if err := json.Unmarshal([]byte(old.Params), &params); err != nil {
		http.Error(w, "invalid saved AWG parameters", 500)
		return
	}
	version := params.Version
	if version == "" {
		version = "3.1"
	}
	if body.Version != "" {
		version = body.Version
	}
	if cfg.Enabled && cfg.Managed && (s.ctrl == nil || s.xray == nil) {
		http.Error(w, "managed AWG requires Xray control and routing", 503)
		return
	}
	if (cfg.Enabled && cfg.PrivateKey == "") || (body.Version != "" && body.Version != params.Version) {
		params, err = amnezia.GenParamsVersion(version)
		if err != nil {
			http.Error(w, "AWG parameter generation failed", 500)
			return
		}
		cfg.Params = store.AWGParamsJSON(params)
	}
	if cfg.Enabled && cfg.PrivateKey == "" {
		cfg.PrivateKey, cfg.PublicKey, err = amnezia.GenKeyPair()
		if err != nil {
			http.Error(w, "AWG key generation failed", 500)
			return
		}
	}
	if cfg == *old && ((cfg.Enabled && s.awgMu.srv != nil) || !cfg.Enabled) {
		writeJSON(w, map[string]any{"ok": true, "enabled": cfg.Enabled, "running": s.awgMu.srv != nil, "managed": cfg.Managed, "version": version, "port": cfg.Port, "public_key": cfg.PublicKey})
		return
	}
	// A managed listener must be down before we allow the controller to remove its guard.
	s.stopAWGServerLocked(*old)
	// Persist the desired mode before starting it: on failure/restart we never silently switch to legacy NAT.
	if err = s.store.SaveAWGServer(cfg); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if cfg.Enabled {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), managedAWGTimeout)
		defer cancel()
		if err = s.startAWGServerLocked(ctx, cfg, params); err != nil {
			_ = s.store.AddEvent("amnezia", "error", "AWG не запущен: "+err.Error(), "{}")
			http.Error(w, err.Error(), 503)
			return
		}
	}
	s.syncFirewall()
	_ = s.store.AddEvent("amnezia", "ok", fmt.Sprintf("AWG: enabled=%t managed=%t", cfg.Enabled, cfg.Managed), "{}")
	writeJSON(w, map[string]any{"ok": true, "enabled": cfg.Enabled, "running": s.awgMu.srv != nil, "managed": cfg.Managed, "version": version, "port": cfg.Port, "public_key": cfg.PublicKey})
}

func (s *Server) stopAWGServerLocked(cfg store.AWGServer) {
	if s.awgMu.srv == nil {
		return
	}
	s.awgMu.srv.Stop()
	s.awgMu.srv = nil
	if s.awgMu.managed != nil {
		s.awgMu.managed = nil
		s.stopManagedAWGInbound()
		amnezia.CloseFirewallPort(cfg.Port)
	} else {
		amnezia.TeardownNAT(cfg.Iface, cfg.Subnet, cfg.Port)
	}
}

func (s *Server) startAWGServerLocked(ctx context.Context, cfg store.AWGServer, params amnezia.AWGParams) error {
	peers, err := s.store.AllAWGPeers()
	if err != nil {
		return err
	}
	srv, err := amnezia.NewServer(amnezia.ServerConfig{Iface: cfg.Iface, Port: cfg.Port, PrivKey: cfg.PrivateKey, Params: params})
	if err != nil {
		return err
	}
	if cfg.Managed {
		m, err := s.startManagedAWGLocked(ctx, srv, cfg, params, peers)
		if err != nil {
			return err
		}
		s.awgMu.managed = m
	} else {
		if err := srv.Start(); err != nil {
			return fmt.Errorf("AWG start: %w", err)
		}
		if err := amnezia.SetupNAT(cfg.Iface, cfg.Subnet, cfg.Port); err != nil {
			srv.Stop()
			return fmt.Errorf("NAT: %w", err)
		}
		for _, p := range peers {
			if !p.Enabled {
				continue
			}
			if err := srv.AddPeer(amnezia.Peer{PublicKey: p.PublicKey, PresharedKey: p.PresharedKey, Address: p.Address}); err != nil {
				_ = s.store.AddEvent("amnezia", "warn", fmt.Sprintf("пир %s не восстановлен: %v", p.Email, err), "{}")
			}
		}
	}
	s.awgMu.srv = srv
	return nil
}

// RestoreAWG restores persisted state without falling back from managed mode to NAT.
func (s *Server) RestoreAWG() {
	ctx, cancel := context.WithTimeout(context.Background(), managedAWGTimeout)
	defer cancel()
	s.restoreAWG(ctx, false)
}

func (s *Server) restoreAWG(ctx context.Context, managedOnly bool) {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	if s.awgMu.srv != nil {
		return
	}
	cfg, err := s.store.GetAWGServer()
	if err != nil || !cfg.Enabled || cfg.PrivateKey == "" || (managedOnly && !cfg.Managed) {
		return
	}
	var params amnezia.AWGParams
	if err = json.Unmarshal([]byte(cfg.Params), &params); err == nil {
		err = s.startAWGServerLocked(ctx, *cfg, params)
	}
	if err != nil {
		_ = s.store.AddEvent("amnezia", "warn", "AWG не восстановлен: "+err.Error(), "{}")
		return
	}
	_ = s.store.AddEvent("amnezia", "ok", "AmneziaWG сервер восстановлен", "{}")
}

func (s *Server) awgCreatePeer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	cfg, err := s.store.GetAWGServer()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if !cfg.Enabled || s.awgMu.srv == nil {
		http.Error(w, "AWG сервер не запущен", 409)
		return
	}
	cl, err := s.store.GetClient(body.Email)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if cl == nil || !cl.Enabled {
		http.Error(w, "enabled client required", 404)
		return
	}
	p, err := s.ensureAWGPeerLocked(r.Context(), *cfg, *cl)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, s.awgPeerResponse(*cfg, *p))
}

func (s *Server) ensureAWGPeer(email string) {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	cfg, err := s.store.GetAWGServer()
	if err != nil || !cfg.Enabled || s.awgMu.srv == nil {
		return
	}
	cl, err := s.store.GetClient(email)
	if err != nil || cl == nil || !cl.Enabled {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), managedAWGTimeout)
	defer cancel()
	if _, err := s.ensureAWGPeerLocked(ctx, *cfg, *cl); err != nil {
		_ = s.store.AddEvent("amnezia", "warn", "AWG peer: "+err.Error(), "{}")
	}
}

func (s *Server) ensureAWGPeerLocked(ctx context.Context, cfg store.AWGServer, cl store.Client) (*store.AWGPeer, error) {
	p, err := s.store.GetAWGPeer(cl.Email)
	if err != nil || p != nil {
		return p, err
	}
	peers, err := s.store.AllAWGPeers()
	if err != nil {
		return nil, err
	}
	used := make(map[string]bool, len(peers))
	for _, p := range peers {
		used[p.Address] = true
	}
	addr, err := amnezia.AssignIP(cfg.Subnet, used)
	if err != nil {
		return nil, err
	}
	priv, pub, err := amnezia.GenKeyPair()
	if err != nil {
		return nil, err
	}
	psk, err := amnezia.GenPresharedKey()
	if err != nil {
		return nil, err
	}
	p = &store.AWGPeer{Email: cl.Email, Name: cl.Name, PrivateKey: priv, PublicKey: pub, PresharedKey: psk, Address: addr, Enabled: true}
	if cfg.Managed {
		subnet, err := netip.ParsePrefix(cfg.Subnet)
		if err != nil {
			return nil, err
		}
		_, users, err := managedAWGPeerSet(append(peers, *p), subnet)
		if err != nil {
			return nil, err
		}
		pctx, cancel := context.WithTimeout(ctx, managedAWGTimeout)
		defer cancel()
		if err = s.restoreManagedAWGInboundLocked(pctx, s.awgMu.managed, users); err != nil {
			return nil, err
		}
	}
	// Publish the DB mapping after the device accepted the key. Until then
	// a managed packet from the new peer has no authorized identity.
	if err := s.awgMu.srv.AddPeer(amnezia.Peer{PublicKey: pub, PresharedKey: psk, Address: addr}); err != nil {
		return nil, err
	}
	if err := s.store.UpsertAWGPeer(*p); err != nil {
		if cleanup := s.awgMu.srv.RemovePeer(pub); cleanup != nil {
			return nil, fmt.Errorf("save peer: %w; cleanup: %v", err, cleanup)
		}
		return nil, err
	}
	_ = s.store.AddEvent("amnezia", "ok", fmt.Sprintf("AWG пир %s создан (%s)", cl.Email, addr), "{}")
	return p, nil
}

// awgPeerResponse — conf + vpn:// + QR chunks для клиента.
// EnsureAWGPeerForSub — публичная обёртка ensureAWGPeer (для sub handler в main.go).
func (s *Server) EnsureAWGPeerForSub(email string) { s.ensureAWGPeer(email) }

func (s *Server) awgPeerResponse(cfg store.AWGServer, p store.AWGPeer) map[string]any {
	var params amnezia.AWGParams
	unmarshalJSONLogged([]byte(cfg.Params), &params)
	// per-client MTU (0 → глобальный дефолт). УРОК владельца: регулировка MTU клиента.
	if m := s.store.ClientMTU(p.Email); m > 0 {
		params.MTU = m
	}
	peer := amnezia.Peer{Name: p.Name, PrivateKey: p.PrivateKey, PublicKey: p.PublicKey, PresharedKey: p.PresharedKey,
		Address: p.Address, ServerPub: cfg.PublicKey, Endpoint: fmt.Sprintf("%s:%d", s.domain, cfg.Port), Params: params, DNS: cfg.DNS}
	qrChunks, _ := amnezia.AWGQRPayload(peer, "XKIT "+p.Name)
	return map[string]any{
		"email": p.Email, "address": p.Address, "enabled": p.Enabled,
		"conf": peer.ClientConf(), "vpn_link": peer.VPNLink(), "qr_chunks": qrChunks,
	}
}

func (s *Server) awgDeletePeer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	if err := s.removeAWGPeer(body.Email); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// removeAWGPeer is shared by the API and client revocation (including the bot).
func (s *Server) removeAWGPeer(email string) error {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	p, err := s.store.GetAWGPeer(email)
	if err != nil || p == nil {
		return err
	}
	if s.awgMu.srv != nil {
		if err := s.awgMu.srv.RemovePeer(p.PublicKey); err != nil {
			return err
		}
	}
	err = s.store.DeleteAWGPeer(p.Email)
	s.revokeAWGFlowsLocked(p.Address)
	return err
}

func (s *Server) revokeAWGFlows(email string) {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	if s.awgMu.managed == nil {
		return
	}
	if p, err := s.store.GetAWGPeer(email); err == nil && p != nil {
		s.revokeAWGFlowsLocked(p.Address)
	}
}

func (s *Server) revokeAWGFlowsLocked(address string) {
	if m := s.awgMu.managed; m != nil {
		if p, err := netip.ParsePrefix(address); err == nil {
			m.bridge.Revoke(p.Addr())
		}
	}
}

// awgPeerConf — GET /api/amnezia/peer?email=... : conf/vpn:// существующего пира.
func (s *Server) awgPeerConf(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	p, _ := s.store.GetAWGPeer(email)
	if p == nil {
		http.Error(w, "peer not found", 404)
		return
	}
	cfg, _ := s.store.GetAWGServer()
	writeJSON(w, s.awgPeerResponse(*cfg, *p))
}

// AWGPeerBySubID — для /sub/<id>/amnezia (main.go): находит пир по sub_id клиента.
func (s *Server) AWGPeerBySubID(subID string) (peer amnezia.Peer, ok bool) {
	var email string
	err := s.store.DB().QueryRow(`SELECT email FROM clients WHERE sub_id=? AND enabled=1`, subID).Scan(&email)
	if err != nil {
		return amnezia.Peer{}, false
	}
	p, _ := s.store.GetAWGPeer(email)
	if p == nil || !p.Enabled {
		return amnezia.Peer{}, false
	}
	cfg, err := s.store.GetAWGServer()
	if err != nil || !cfg.Enabled {
		return amnezia.Peer{}, false
	}
	var params amnezia.AWGParams
	unmarshalJSONLogged([]byte(cfg.Params), &params)
	if m := s.store.ClientMTU(email); m > 0 {
		params.MTU = m
	} // per-client MTU в подписку
	return amnezia.Peer{Name: p.Name, PrivateKey: p.PrivateKey, PublicKey: p.PublicKey, PresharedKey: p.PresharedKey,
		Address: p.Address, ServerPub: cfg.PublicKey, Endpoint: fmt.Sprintf("%s:%d", s.domain, cfg.Port), Params: params, DNS: cfg.DNS}, true
}
