package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

// AWG-каскад мастер→нода. Нода поднимает AWG-сервер (через агента), мастер — AWG-клиент
// (userspace netstack, без TUN/root) + локальный SOCKS5 для форвардинга трафика в туннель.
// Xray outbound мастера → socks5://127.0.0.1:<port> → AWG-туннель → нода → интернет.

type awgCascade struct {
	pathMu      sync.Mutex
	dnsServers  []string // immutable under mu; pathMu serializes changes
	pathTarget  awgPathTarget
	originalIP  netip.Addr
	mu          sync.Mutex
	client      *amnezia.Client
	socksLn     net.Listener
	socksPort   int
	probes      sync.Map // loopback peer address -> *awgProbeDial, only during CONNECT
	nodeID      string
	nodePub     string
	nodePort    int
	params      amnezia.AWGParams
	mtuOverride *int
	mtuProbe    awgMTUProbe // protected by mu, valid only for this live cascade
	masterPriv  string
	masterPub   string
	masterIP    string
	subnet      string
	running     bool
}

var (
	cascadesMu sync.Mutex
	cascades   = map[string]*awgCascade{} // nodeID → cascade
)

// POST /api/nodes/awg-cascade {id, action:start|stop, port} — поднять/остановить AWG-каскад.
func (s *Server) awgCascadeHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"`
		Port   int    `json:"port"` // UDP порт AWG на ноде (0=51821)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	unlock, err := s.nodesAPI().LockNodeEdit(req.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer unlock()
	var host string
	if err := s.store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, req.ID).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if surveyRunning(req.ID) {
		http.Error(w, "идёт проверка транспортов ноды — дождитесь её завершения", http.StatusConflict)
		return
	}
	switch req.Action {
	case "stop":
		s.stopAWGCascadeAndRestore(req.ID)
		writeJSON(w, map[string]any{"ok": true, "running": false})
	case "start", "":
		c, err := s.startAWGCascade(req.ID, host, req.Port)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "running": true, "node_id": req.ID,
			"socks_port": c.socksPort, "awg_port": c.nodePort, "node_pub": c.nodePub, "master_ip": c.masterIP})
	default:
		http.Error(w, "action: start|stop", 400)
	}
}

// GET /api/nodes/awg-cascade/test?id&addr — прямой TCP dial через каскад (диагностика).
func (s *Server) awgCascadeTest(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	addr := r.URL.Query().Get("addr")
	if addr == "" {
		addr = "1.1.1.1:80"
	}
	cascadesMu.Lock()
	c := cascades[id]
	cascadesMu.Unlock()
	if c == nil {
		http.Error(w, "каскад не запущен", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := c.dialAWG(ctx, "tcp", addr, false)
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error(), "ms": time.Since(start).Milliseconds()})
		return
	}
	defer conn.Close()
	// шлём HTTP GET
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", addr)
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	writeJSON(w, map[string]any{"ok": true, "ms": time.Since(start).Milliseconds(), "response": string(buf[:n])})
}

// GET /api/nodes/awg-cascade?id — статус каскада.
func (s *Server) awgCascadeStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	cascadesMu.Lock()
	c := cascades[id]
	cascadesMu.Unlock()
	// The node card only needs the running state and listener ports. Never
	// request the client configuration for a read-only status label.
	if r.URL.Query().Get("summary") == "1" {
		status := map[string]any{"id": id, "running": false}
		if c != nil {
			c.mu.Lock()
			if c.running {
				status["running"] = true
				status["socks_port"] = c.socksPort
				status["awg_port"] = c.nodePort
			}
			c.mu.Unlock()
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, status)
		return
	}
	if c == nil {
		writeJSON(w, map[string]any{"running": false})
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	writeJSON(w, map[string]any{"running": c.running, "socks_port": c.socksPort, "awg_port": c.nodePort, "node_pub": c.nodePub, "master_ip": c.masterIP, "client_uapi": c.client.UAPI()})
}

// probeAWGCascade проверяет SOCKS-handshake локального data plane, а не UDP-порт AWG.
// Это только локальная диагностика. Здоровье подтверждает отдельный HTTPS-обмен.
func (s *Server) probeAWGCascade(ctx context.Context, nodeID string) (bool, float64) {
	start := time.Now()
	cascadesMu.Lock()
	c := cascades[nodeID]
	cascadesMu.Unlock()
	if c == nil {
		return false, 0
	}
	c.mu.Lock()
	port, running := c.socksPort, c.running
	c.mu.Unlock()
	if !running {
		return false, 0
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	// DialContext stops watching ctx once connected; unblock a stalled SOCKS handshake too.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return false, 0
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false, 0
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 5 || reply[1] != 0 {
		return false, 0
	}
	return true, float64(time.Since(start).Microseconds()) / 1000
}

// stopAWGCascadePersist гасит каскад и запрещает его восстановление после рестарта панели.
func (s *Server) stopAWGCascadePersist(nodeID string) {
	s.stopAWGCascade(nodeID)
	s.store.DeleteAWGCascade(nodeID)
}

// stopAWGCascadeAndRestore возвращает outbound ноды к сохранённому xray-транспорту.
func (s *Server) stopAWGCascadeAndRestore(nodeID string) {
	s.stopAWGCascadePersist(nodeID)
	s.restoreMasterOutboundXray(nodeID)
}

// Only stored in awg_cascades.params. nil keeps legacy NodeMTU; zero inherits the global default.
type cascadeParams struct {
	amnezia.AWGParams
	MTUOverride *int `json:"mtu_override,omitempty"`
}

func (p cascadeParams) effectiveMTU(st *store.Store, id string) int {
	if p.MTUOverride == nil {
		return st.NodeMTU(id)
	}
	if mtu := *p.MTUOverride; mtu >= store.MTUMin && mtu <= store.MTUMax {
		return mtu
	}
	return st.DefaultNodeMTU()
}

func (s *Server) cascadeMTUs() map[string]cascadeParams {
	out := make(map[string]cascadeParams)
	for _, c := range s.store.EnabledAWGCascades() {
		var p cascadeParams
		if json.Unmarshal([]byte(c.Params), &p) != nil {
			p = cascadeParams{}
		}
		// Stored MTU is a snapshot, not an override. Only a live client confirms it.
		out[c.NodeID] = cascadeParams{MTUOverride: p.MTUOverride}
	}
	cascadesMu.Lock()
	defer cascadesMu.Unlock()
	for id, c := range cascades {
		out[id] = cascadeParams{c.params, c.mtuOverride}
	}
	return out
}

func (s *Server) startAWGCascade(nodeID, host string, awgPort int) (*awgCascade, error) {
	params, err := amnezia.GenParams()
	if err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	// Restore only the MTU inputs. Legacy records can have incomplete AWG parameters.
	var raw string
	err = s.store.DB().QueryRow(`SELECT params FROM awg_cascades WHERE node_id=? AND enabled=1`, nodeID).Scan(&raw)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	var saved cascadeParams
	saved.S4 = params.S4
	if raw != "" && (json.Unmarshal([]byte(raw), &saved) != nil || saved.S4 < 0 || saved.S4 > 255) {
		return nil, fmt.Errorf("не удалось прочитать параметры AWG")
	}
	params.S4 = saved.S4
	if awgPort == 0 {
		awgPort = 51821
	}
	if awgPort < 1 || awgPort > 65535 {
		return nil, fmt.Errorf("некорректный порт AWG")
	}
	// Refuse unsupported DNS before even requesting tunnel access on the node.
	if _, err := s.savedAWGDNS(nodeID); err != nil {
		return nil, err
	}
	// Do not stop a working cascade when the new UDP path is blocked.
	target, err := s.nodesAPI().AWGEnsureTunnelAccess(nodeID, host, awgPort)
	if err != nil {
		return nil, err
	}
	return s.startCascade(nodeID, target, netip.AddrPortFrom(target.IP, uint16(awgPort)), cascadeParams{params, saved.MTUOverride}, false, nil)
}

var errMTUPathChanged = fmt.Errorf("адрес или порт AWG изменился")

// Reuse both the authenticated address and the padding for the change and any rollback.
func (s *Server) restartMTUCascade(c *awgCascade, endpoint netip.AddrPort, target nodesapi.AWGTarget, expected *awgCascade, override *int) (*awgCascade, error) {
	if endpoint.Addr().Unmap() != target.IP || int(endpoint.Port()) != c.nodePort {
		return nil, errMTUPathChanged
	}
	return s.startCascade(c.nodeID, target, endpoint, cascadeParams{c.params, override}, true, expected)
}

func (s *Server) startCascade(nodeID string, target nodesapi.AWGTarget, addr netip.AddrPort, saved cascadeParams, changingMTU bool, expected *awgCascade) (*awgCascade, error) {
	gate := &s.pathSlot(nodeID).agentMu
	gate.Lock()
	defer gate.Unlock()
	// Re-read under the same gate as a live DNS change. MTU restarts and
	// rollbacks also enter here, without going through startAWGCascade.
	servers, err := s.savedAWGDNS(nodeID)
	if err != nil {
		return nil, err
	}
	endpoint, awgPort := addr.String(), int(addr.Port())
	if pending, err := s.store.PendingExitDNS(""); err != nil || pending && (changingMTU || !s.canResumeDNSCascade(nodeID, awgPort)) {
		return nil, errXrayDNSBusy
	}
	// ключи мастера-клиента
	mPriv, mPub, err := amnezia.GenKeyPair()
	if err != nil {
		return nil, fmt.Errorf("master keygen: %w", err)
	}
	// MTU каскада ноды (0 → глобальный дефолт). УРОК владельца: регулировка MTU каскада.
	// params.MTU используется ОБЕМЯ концами (нода-сервер TUN + мастер-клиент netstack).
	saved.MTU = saved.effectiveMTU(s.store, nodeID)
	params := saved.AWGParams
	subnet := "10.9.0.0/24"
	masterIP := "10.9.0.2"
	// 1) нода: поднять AWG-сервер через агента (POST /tunnel start)
	cfg := map[string]any{
		"port": awgPort, "subnet": subnet, "iface": "awg-cascade",
		"params": params, "master_pub": mPub, "master_ip": masterIP,
	}
	cfgBytes := marshalJSONLogged(cfg)
	body := fmt.Sprintf(`{"action":"start","config":%s}`, cfgBytes)
	token := s.agentToken(nodeID)
	remote := fmt.Sprintf("curl -s --max-time 20 -X POST -H 'X-Agent-Token: %s' -H 'Content-Type: application/json' -d '%s' http://127.0.0.1:9101/tunnel", token, body)
	if !changingMTU {
		s.stopAWGUsing(nodeID, target.Run)
	} else if err := s.stopMTUCascade(nodeID, expected, addr, target); err != nil {
		return nil, err
	}
	out, err := target.Run(remote)
	if err != nil {
		return nil, fmt.Errorf("нода AWG start: %v: %s", err, out)
	}
	var nodeResp map[string]any
	if unmarshalJSONLogged([]byte(strings.TrimSpace(out)), &nodeResp) != nil {
		return nil, fmt.Errorf("нода AWG ответ: %s", out)
	}
	if ok, _ := nodeResp["ok"].(bool); !ok {
		return nil, fmt.Errorf("нода AWG не запустился: %s", out)
	}
	nodePub, _ := nodeResp["pub_key"].(string)

	// 2) мастер: AWG-клиент (userspace)
	client, err := amnezia.NewClient(amnezia.ClientConfig{
		PrivKey: mPriv, PeerPubKey: nodePub, Endpoint: endpoint,
		LocalIP: masterIP, Params: params,
	})
	if err != nil {
		return nil, err
	}
	if err := client.Start(amnezia.ClientConfig{
		PrivKey: mPriv, PeerPubKey: nodePub, Endpoint: endpoint,
		LocalIP: masterIP, Params: params,
	}); err != nil {
		return nil, fmt.Errorf("master AWG client: %w", err)
	}
	// 3) локальный SOCKS5 сервер → форвардинг через AWG-туннель
	ln, reuseOutbound, err := s.masterSOCKSListener(nodeID)
	if err != nil {
		client.Stop()
		return nil, fmt.Errorf("socks listen: %w", err)
	}
	socksPort := ln.Addr().(*net.TCPAddr).Port
	c := &awgCascade{client: client, socksLn: ln, socksPort: socksPort, nodeID: nodeID,
		nodePub: nodePub, nodePort: awgPort, params: params, mtuOverride: saved.MTUOverride, masterPriv: mPriv, masterPub: mPub,
		masterIP: masterIP, subnet: subnet, running: true}
	c.installDNS(servers)
	go c.socksServe()
	cascadesMu.Lock()
	cascades[nodeID] = c
	cascadesMu.Unlock()

	// Не заменяем сохранённый MTU, пока мастер не подтвердил маршрут через SOCKS.
	if !reuseOutbound {
		if err := s.setMasterOutboundSOCKS(nodeID, socksPort); err != nil {
			return c, fmt.Errorf("не удалось подтвердить маршрут каскада AWG")
		}
	}
	paramsJSON := marshalJSONLogged(saved)
	if err := s.store.UpsertAWGCascade(store.AWGCascade{NodeID: nodeID, Port: awgPort, MasterPriv: mPriv, MasterPub: mPub,
		NodePub: nodePub, Params: string(paramsJSON), MasterIP: masterIP, Subnet: subnet, Enabled: true}); err != nil {
		return c, fmt.Errorf("не удалось сохранить параметры каскада AWG")
	}
	s.store.AddEvent("awg_cascade", "ok", fmt.Sprintf("AWG-каскад %s поднят (нода :%d UDP, мастер socks :%d)", nodeID, awgPort, socksPort), fmt.Sprintf(`{"node":%q}`, nodeID))
	return c, nil
}

// RestoreAWGCascades — вызывается из main.go при старте панели: переподнять сохранённые каскады.
// Нода-сервер уже персистентен (агент restoreAWGTunnel); мастер-клиент восстанавливаем из БД.
func (s *Server) RestoreAWGCascades() {
	for _, c := range s.store.EnabledAWGCascades() {
		var host string
		if s.store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, c.NodeID).Scan(&host) != nil {
			continue
		}
		if _, err := s.startAWGCascade(c.NodeID, host, c.Port); err != nil {
			s.store.AddEvent("awg_cascade", "error", fmt.Sprintf("каскад %s не восстановлен: %v", c.NodeID, err), "{}")
			continue
		}
		s.store.AddEvent("awg_cascade", "ok", fmt.Sprintf("AWG-каскад %s восстановлен при старте панели", c.NodeID), "{}")
	}
}

// reapplyAWGCascade — переподнять запущенный AWG-каскад с актуальным MTU ноды.
// Вызывается после смены MTU. Если каскад не запущен — ничего не делает.
func (s *Server) reapplyAWGCascade(nodeID string) {
	_, c, err := s.activeNodeMTU(nodeID)
	if err != nil || c == nil {
		return
	}
	if _, err := s.applyCascadeMTU(c, c.mtuOverride, ""); err != nil {
		s.store.AddEvent("awg_cascade", "error", fmt.Sprintf("MTU reapply %s: %v", nodeID, err), "{}")
	}
}

func (s *Server) stopAWGCascade(nodeID string) {
	s.stopAWGUsing(nodeID, nil)
}

// Recheck after SSH/UFW, excluding explicit path changes until the peer is stopped.
func (s *Server) stopMTUCascade(nodeID string, expected *awgCascade, endpoint netip.AddrPort, target nodesapi.AWGTarget) error {
	cascadesMu.Lock()
	if cascades[nodeID] != expected {
		cascadesMu.Unlock()
		return errMTUPathChanged
	}
	if expected == nil {
		cascadesMu.Unlock()
		return nil // Rollback after the new agent or client failed to start.
	}
	if !expected.pathMu.TryLock() {
		cascadesMu.Unlock()
		return errMTUPathChanged
	}
	live, err := expected.client.LiveEndpoint()
	if err != nil || live != endpoint {
		cascadesMu.Unlock()
		expected.pathMu.Unlock()
		return errMTUPathChanged
	}
	delete(cascades, nodeID)
	cascadesMu.Unlock()
	s.stopLockedAWG(nodeID, expected, target.Run)
	return nil
}

func (s *Server) stopAWGUsing(nodeID string, run func(string) (string, error)) {
	cascadesMu.Lock()
	c := cascades[nodeID]
	delete(cascades, nodeID)
	cascadesMu.Unlock()
	if c == nil {
		return
	}
	c.pathMu.Lock()
	s.stopLockedAWG(nodeID, c, run)
}

func (s *Server) stopLockedAWG(nodeID string, c *awgCascade, run func(string) (string, error)) {
	c.mu.Lock()
	if c.socksLn != nil {
		c.socksLn.Close()
	}
	if c.client != nil {
		c.client.Stop()
	}
	c.running = false

	c.mu.Unlock()
	c.pathMu.Unlock()
	// нода: остановить AWG-сервер
	var host string
	if run == nil && s.store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, nodeID).Scan(&host) == nil {
		run = func(command string) (string, error) { return s.sshToNode(host, command) }
	}
	if run != nil {
		token := s.agentToken(nodeID)
		run(fmt.Sprintf("curl -s --max-time 15 -X POST -H 'X-Agent-Token: %s' -d '{\"action\":\"stop\"}' http://127.0.0.1:9101/tunnel", token))
		// Never delete a rule by port alone: it may belong to another service.
	}
	s.store.AddEvent("awg_cascade", "ok", "AWG-каскад "+nodeID+" остановлен", fmt.Sprintf(`{"node":%q}`, nodeID))
}

// socksServe — минимальный SOCKS5 сервер, форвардит через AWG-туннель (client.DialContext).
func (c *awgCascade) socksServe() {
	for {
		conn, err := c.socksLn.Accept()
		if err != nil {
			return
		}
		go c.handleSocks(conn)
	}
}

func (c *awgCascade) handleSocks(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	// greeting: VER NMETHODS METHODS
	buf := make([]byte, 257)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return
	}
	if buf[0] != 5 {
		return
	}
	nmethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nmethods]); err != nil {
		return
	}
	conn.Write([]byte{5, 0}) // no auth
	// request: VER CMD RSV ATYP DST.ADDR DST.PORT
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return
	}
	if buf[1] != 1 { // CONNECT only
		conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch buf[3] {
	case 1: // IPv4
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 3: // domain
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return
		}
		dlen := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:dlen]); err != nil {
			return
		}
		host = string(buf[:dlen])
	case 4: // IPv6
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		conn.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])
	addr := fmt.Sprintf("%s:%d", host, port)
	// dial через AWG-туннель
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var target net.Conn
	var err error
	if p, ok := c.probes.Load(conn.RemoteAddr().String()); ok && p.(*awgProbeDial).addr == addr {
		probe := p.(*awgProbeDial)
		target, err = c.dialAWG(probe.ctx, "tcp", addr, true)
		if err == errAWGProbeDNS {
			probe.dnsFailed.Store(true)
		}
	} else {
		target, err = c.dialAWG(ctx, "tcp", addr, false)
	}
	if err != nil {
		log.Printf("AWG socks dial %s: %v", addr, err)
		conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	conn.SetDeadline(time.Time{})
	// bidirectional copy
	done := make(chan struct{}, 2)
	go func() { io.Copy(target, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, target); done <- struct{}{} }()
	<-done
}
