package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/mtuprobe"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// MTU-регулировка туннелей (каскад + клиенты). УРОК владельца: «для каскада что
// для подключения клиентов нужна регулировка mtu иногда это очень решает».
// РФ-мобилки/PPPoE/ТСПУ режут фрагменты; AWG padding добавляется сверху inner MTU.
// Подбор каскада = бинарный поиск максимального проходящего DF-пинга мастер→нода.

// GET /api/mtu — дефолты MTU по туннелям (client=клиент→мастер, node=мастер→нода) + границы.
func (s *Server) getMTU(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"client": s.store.DefaultClientMTU(),
		"node":   s.store.DefaultNodeMTU(),
		"min":    store.MTUMin,
		"max":    store.MTUMax,
	})
}

// Reapplying either transport also replaces the master's outbound.
func (s *Server) mtuDNSReady(id string) error {
	for _, target := range []string{id, ""} {
		if pending, err := s.store.PendingExitDNS(target); err != nil || pending {
			return nodesapi.ErrDNSUnconfirmed
		}
	}
	return nil
}

// POST /api/mtu/default {client?, node?} — дефолты MTU по туннелям (0=сброс к 1280).
func (s *Server) setMTUDefault(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Client *int `json:"client"`
		Node   *int `json:"node"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "ожидалось {client, node}", 400)
		return
	}
	okVal := func(v *int) bool {
		if v == nil {
			return true
		}
		return *v == 0 || (*v >= store.MTUMin && *v <= store.MTUMax)
	}
	if !okVal(req.Client) || !okVal(req.Node) {
		http.Error(w, fmt.Sprintf("mtu: %d..%d (0=сброс)", store.MTUMin, store.MTUMax), 400)
		return
	}
	if req.Node != nil {
		s.pathGuard.Lock()
		defer s.pathGuard.Unlock()
		if *req.Node == 0 {
			*req.Node = store.MTUDefault
		}
	}
	changeNode := req.Node != nil && *req.Node != s.store.DefaultNodeMTU()
	if changeNode {
		nodes, err := s.nodesForDefaultMTU()
		if err != nil {
			http.Error(w, "Не удалось проверить маршруты", 503)
			return
		}
		for _, n := range nodes {
			if n.MTU != 0 {
				continue
			}
			if err := s.mtuDNSReady(n.ID); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			if !n.Enabled {
				continue
			}
			p, e := s.preference(n.ID)
			if nodesapi.SiteMigrationPending(s.store, n.ID) {
				http.Error(w, "Сначала подтвердите результат миграции сайта ноды", http.StatusConflict)
				return
			}
			status, _, _, _ := applyJobStatus(n.ID)
			if e != nil || p.Mode != "legacy" || status == "pending" {
				http.Error(w, "Сначала верните исходный маршрут нод с общим MTU", 409)
				return
			}
		}
	}
	if req.Client != nil {
		s.store.SetDefaultClientMTU(*req.Client)
	}
	if changeNode {
		s.store.SetDefaultNodeMTU(*req.Node)
		// A-31: применить новый дефолт к наследующим туннелям (nodes.mtu=0).
		// Прежде /api/mtu/default менял настройку и сразу возвращал ok, но не
		// вызывал reapply для нод с mtu=0 — их master/node configs оставались
		// прежними до посторонней операции. После A-01 это видимое расхождение.
		s.reapplyInheritingNodes()
	}
	s.store.AddEvent("mtu", "ok", fmt.Sprintf("дефолт MTU клиент→мастер=%d, мастер→нода=%d",
		s.store.DefaultClientMTU(), s.store.DefaultNodeMTU()), "{}")
	// Результат reapply наследующих нод (если был) — в событиях per-node.
	resp := map[string]any{"ok": true, "client": s.store.DefaultClientMTU(), "node": s.store.DefaultNodeMTU()}
	if req.Node != nil {
		resp["inherited_reapply"] = "done"
	}
	writeJSON(w, resp)
}

// Select the active transport and its raw override for both the guard and reapply.
func (s *Server) nodesForDefaultMTU() ([]store.Node, error) {
	nodes, err := s.store.AllNodesFull()
	if err != nil {
		return nil, err
	}
	awg := s.cascadeMTUs()
	for i := range nodes {
		n := &nodes[i]
		if p, ok := awg[n.ID]; ok {
			n.Tunnel = "awg"
			if p.MTUOverride != nil {
				n.MTU = *p.MTUOverride
			}
		}
	}
	return nodes, nil
}

func (s *Server) reapplyInheritingNodes() {
	all, err := s.nodesForDefaultMTU()
	if err != nil {
		s.store.AddEvent("mtu", "error", "не удалось загрузить список нод для обновления MTU: "+err.Error(), "{}")
		return
	}
	for _, n := range all {
		if !n.Enabled || n.MTU != 0 {
			continue // mtu=0 → наследует дефолт; остальные имеют явный override
		}
		if n.Tunnel == "" || n.Tunnel == "awg" {
			// AWG-каскад — отдельный механизм (reapplyAWGCascade).
			s.reapplyAWGCascade(n.ID)
			continue
		}
		if err := s.reapplyNodeTunnel(n.ID); err != nil {
			s.store.AddEvent("mtu", "error",
				fmt.Sprintf("не удалось применить общий MTU на ноде %s: %v", n.ID, err),
				fmt.Sprintf(`{"node":%q}`, n.ID))
		}
	}
}

// POST /api/nodes/mtu {id, mtu} — MTU каскада ноды (0=дефолт). Применяется к ОБЕМ концам.
//
// АСИНХРОННО (задача 1.2.4 #1): применение занимает 60–90с (SSH/gRPC на оба конца +
// readback-проверка) → HTTP-клиент отваливался по таймауту. Хендлер возвращает 202 +
// job_id; применение идёт в горутине; UI поллит GET /api/nodes/apply-status?id= до
// status=applied и показывает «применяю…». ВНУТРЕННИЕ вызовы (survey, авто-синхронизация
// MTU при старте) зовут reapplyNodeTunnel напрямую — тот остался синхронным.
func (s *Server) setNodeMTU(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        string `json:"id"`
		MTU       *int   `json:"mtu"`
		Transport string `json:"transport"`
		ProbeID   string `json:"probe_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" || req.MTU == nil {
		http.Error(w, "ожидалось {id, mtu}", 400)
		return
	}
	mtu := *req.MTU
	if mtu != 0 && (mtu < store.MTUMin || mtu > store.MTUMax) {
		http.Error(w, fmt.Sprintf("mtu: %d..%d (0=сброс)", store.MTUMin, store.MTUMax), 400)
		return
	}
	if surveyRunning(req.ID) {
		http.Error(w, "идёт проверка транспортов ноды — дождитесь её завершения", 409)
		return
	}
	if err := s.mtuDNSReady(req.ID); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	var previous int
	if err := s.store.DB().QueryRow(`SELECT mtu FROM nodes WHERE id=?`, req.ID).Scan(&previous); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	tr, active, err := s.activeNodeMTU(req.ID)
	if err != nil || req.Transport != "" && req.Transport != tr || active != nil && (active.client == nil || !active.client.Running()) {
		http.Error(w, "MTU недоступен или транспорт изменился", 409)
		return
	}
	if req.ProbeID != "" && !active.matchesMTUProbe(req.ProbeID, mtu) {
		http.Error(w, "подбор устарел, повторите подбор", http.StatusConflict)
		return
	}
	// Reserve the job before changing the value read by both tunnel builders.
	jobID, ok := s.startApplyJob(req.ID, "mtu", func() error {
		id := req.ID
		if err := s.mtuDNSReady(id); err != nil {
			return err
		}
		current, c, err := s.activeNodeMTU(id)
		if err != nil || current != tr || c != active || c != nil && !c.client.Running() {
			return fmt.Errorf("подключение изменилось")
		}
		var effective int
		var applyErr error
		if c != nil {
			// nodes.mtu belongs to the dormant Xray inbound, including its zero override.
			effective, applyErr = s.applyCascadeMTU(c, req.MTU, req.ProbeID)
		} else {
			if err := s.store.CompareAndSetNodeMTU(id, previous, mtu); err != nil {
				return err
			}
			effective = s.store.NodeMTU(id)
			if applyErr = s.reapplyNodeTunnel(id); applyErr != nil && !errors.Is(applyErr, nodesapi.ErrMTUOutcomeUnknown) {
				if err := s.store.CompareAndSetNodeMTU(id, mtu, previous); err != nil {
					applyErr = fmt.Errorf("%w; возврат MTU не подтверждён", applyErr)
				}
			}
		}
		if applyErr != nil {
			s.store.AddEvent("mtu", "error", fmt.Sprintf("нода %s: %v", id, applyErr), fmt.Sprintf(`{"node":%q}`, id))
			return applyErr
		}
		s.store.AddEvent("mtu", "ok", fmt.Sprintf("нода %s: %s, MTU %d", id, tr, effective), fmt.Sprintf(`{"node":%q}`, id))
		j := lookupApplyJob(id)
		j.mu.Lock()
		j.mtu, j.transport = effective, tr
		j.mu.Unlock()
		return nil
	})
	if !ok {
		http.Error(w, "применение для этой ноды уже идёт — дождитесь завершения", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]any{"ok": true, "id": req.ID, "status": "pending", "job_id": jobID})
}

// POST /api/clients/mtu {email, mtu} — MTU клиента (течёт в его подписку/conf/QR).
func (s *Server) setClientMTU(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
		MTU   int    `json:"mtu"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" {
		http.Error(w, "email обязателен", 400)
		return
	}
	if req.MTU != 0 && (req.MTU < store.MTUMin || req.MTU > store.MTUMax) {
		http.Error(w, fmt.Sprintf("mtu: %d..%d (0=дефолт)", store.MTUMin, store.MTUMax), 400)
		return
	}
	effective, err := s.store.SetClientMTU(req.Email, req.MTU)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "client not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "client MTU not saved", http.StatusInternalServerError)
		return
	}
	s.store.AddEvent("mtu", "ok", fmt.Sprintf("клиент %s: MTU → %d", req.Email, req.MTU), "{}")
	writeJSON(w, map[string]any{"ok": true, "email": req.Email, "mtu": effective})
}

// POST /api/nodes/mtu-probe {id, transport?} — DF-пинги до внешнего адреса активного транспорта.
func (s *Server) probeNodeMTU(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        string `json:"id"`
		Transport string `json:"transport"`
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	fail := func(status int, msg string) {
		if ctx.Err() != nil {
			status, msg = 504, "подбор MTU прерван"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		writeJSON(w, map[string]any{"ok": false, "id": req.ID, "error": msg, "path_mtu": 0})
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		fail(400, "id обязателен")
		return
	}
	const maxPathMTU = 1500
	type target struct {
		transport, host string
		cascade         *awgCascade
		port            uint16
		s4              int
	}
	snapshot := func() (target, error) {
		tr, c, err := s.activeNodeMTUContext(ctx, req.ID)
		if err != nil {
			return target{}, err
		}
		if req.Transport != "" && req.Transport != tr {
			return target{}, errors.New("транспорт ноды изменился, повторите подбор")
		}
		dst := target{transport: tr, cascade: c}
		if c != nil {
			if !c.pathMu.TryLock() {
				return target{}, errors.New("меняется маршрут AWG")
			}
			defer c.pathMu.Unlock()
			if !c.mu.TryLock() {
				return target{}, errors.New("каскад AWG занят, повторите попытку")
			}
			client := c.client
			dst.s4 = c.params.S4
			c.mu.Unlock()
			if client == nil || dst.s4 < 0 || dst.s4 > maxPathMTU {
				return target{}, errors.New("не удалось проверить параметры AWG")
			}
			addr, err := client.LiveEndpoint()
			if err != nil {
				return target{}, errors.New("не удалось определить текущий адрес AWG")
			}
			dst.host, dst.port = addr.Addr().String(), addr.Port()
			return dst, nil
		}
		if entry, ok := s.nodePaths.Load(req.ID); ok {
			slot := entry.(*pathSlot)
			if !slot.lockContext(ctx) {
				return target{}, errPathTimeout
			}
			dst.host = slot.endpoint
			slot.mu.Unlock()
		}
		if dst.host == "" {
			if err := s.store.DB().QueryRowContext(ctx, `SELECT host FROM nodes WHERE id=?`, req.ID).Scan(&dst.host); err != nil {
				return target{}, errors.New("не удалось проверить адрес ноды")
			}
		}
		return dst, nil
	}
	dst, err := snapshot()
	if err == sql.ErrNoRows {
		fail(404, "нода не найдена")
		return
	}
	if err != nil {
		fail(409, err.Error())
		return
	}
	// Все размеры проверяем на одном IP, даже если у домена несколько A/AAAA.
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", dst.host)
	if err != nil || len(ips) == 0 {
		fail(422, "не удалось определить адрес ноды")
		return
	}
	ip := ips[0].Unmap()
	if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		fail(422, "некорректный адрес ноды")
		return
	}
	overhead := pathPingOverhead(ip.String())
	var pingErr error
	best, successes := mtuprobe.Search(store.MTUMin, maxPathMTU, func(mtu int) bool {
		if pingErr != nil || ctx.Err() != nil {
			return false
		}
		var ok bool
		ok, pingErr = s.pingDF(ctx, ip, mtu-overhead)
		return ok
	})
	if pingErr != nil {
		fail(502, "не удалось выполнить DF-пинг")
		return
	}
	if successes == 0 {
		fail(422, "ни один DF-пинг не прошёл — MTU не измерен")
		return
	}
	// Не удерживаем блокировки на время DNS и пингов. Ответ относится только к исходному пути.
	if now, err := snapshot(); err != nil || now != dst || ctx.Err() != nil {
		fail(409, "маршрут ноды изменился или недоступен, повторите подбор")
		return
	}
	// Заголовки IP+UDP занимают столько же, сколько IP+ICMP. Поверх них
	// AWG добавляет 16 байт заголовка, 16 тега, S4; оставляем ещё 16 в запасе.
	rec := best
	if dst.cascade != nil {
		const wgHeader, tag, margin = 16, 16, 16
		rec -= overhead + wgHeader + tag + dst.s4 + margin
		if rec < store.MTUMin {
			fail(422, "измеренный путь слишком мал даже для минимального MTU AWG")
			return
		}
	} else {
		// Для домена MSS считается как для IPv4. Если пинг шёл по IPv6, учитываем только разницу IP-заголовков.
		rec -= overhead - pathPingOverhead(dst.host)
		if rec < store.MTUMin {
			fail(422, "измеренный путь слишком мал даже для минимального MTU TCP")
			return
		}
	}
	rec = min(rec, store.MTUMax)
	result := map[string]any{"ok": true, "id": req.ID, "transport": dst.transport, "recommended": rec, "path_mtu": best, "min": store.MTUMin, "max": store.MTUMax}
	if c := dst.cascade; c != nil {
		// Keep the target server-side. The browser never supplies a network address.
		p := awgMTUProbe{id: newUUID(), endpoint: netip.AddrPortFrom(ip, dst.port), mtu: rec, expires: time.Now().Add(10 * time.Minute)}
		c.mu.Lock()
		c.mtuProbe = p
		c.mu.Unlock()
		result["probe_id"] = p.id
	}
	writeJSON(w, result)
}

// Store only the latest estimate. Replacing the cascade invalidates its estimates.
type awgMTUProbe struct {
	id       string
	endpoint netip.AddrPort
	mtu      int
	expires  time.Time
}

func (c *awgCascade) matchesMTUProbe(id string, mtu int) bool {
	if c == nil || c.client == nil {
		return false
	}
	addr, err := c.client.LiveEndpoint()
	return err == nil && c.matchesMTUAt(id, mtu, addr)
}

func (c *awgCascade) matchesMTUAt(id string, mtu int, addr netip.AddrPort) bool {
	c.mu.Lock()
	p := c.mtuProbe
	c.mu.Unlock()
	if p.id != id || p.mtu != mtu || !time.Now().Before(p.expires) {
		return false
	}
	return p.endpoint == netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// Authenticate the exact endpoint once, before stopping anything. A rollback must
// not re-resolve the host or replace another session that took over in the interim.
func (s *Server) applyCascadeMTU(c *awgCascade, override *int, probeID string) (int, error) {
	if c.client == nil || !c.pathMu.TryLock() {
		return 0, errMTUPathChanged
	}
	endpoint, err := c.client.LiveEndpoint()
	c.pathMu.Unlock()
	if err != nil || int(endpoint.Port()) != c.nodePort {
		return 0, errMTUPathChanged
	}
	if probeID != "" && (override == nil || !c.matchesMTUAt(probeID, *override, endpoint)) {
		return 0, errMTUPathChanged
	}
	n := s.getNode(c.nodeID)
	if n == nil {
		return 0, errors.New("нода не найдена")
	}
	target, err := s.nodesAPI().AWGEnsureTunnelAccessAt(c.nodeID, n.Host, endpoint)
	if err != nil {
		return 0, err
	}
	next, err := s.restartMTUCascade(c, endpoint, target, c, override)
	if err == nil {
		return next.params.MTU, nil
	}
	if !errors.Is(err, errMTUPathChanged) && !c.client.Running() {
		if _, rollbackErr := s.restartMTUCascade(c, endpoint, target, next, c.mtuOverride); rollbackErr != nil {
			return 0, fmt.Errorf("%w; восстановление AWG не подтверждено", err)
		}
	}
	return 0, err
}

// pingDF проверяет внешний IP с запретом фрагментации, без обратного DNS.
func (s *Server) pingDF(ctx context.Context, ip netip.Addr, payload int) (bool, error) {
	family := "-4"
	if ip.Is6() {
		family = "-6"
	}
	err := exec.CommandContext(ctx, "ping", family, "-n", "-M", "do", "-c", "1", "-W", "2", "-s", strconv.Itoa(payload), ip.String()).Run()
	// iputils: 1 — нет ответа, 2 — ошибка самой команды, а не предел пути.
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 {
		return false, nil
	}
	return err == nil, err
}

// POST /api/clients/mtu-probe {email} — рекомендованный MTU клиента. Клиентский путь
// (мобилка→мастер) панель напрямую не меряет — recommended = дефолт с запасом.
func (s *Server) probeClientMTU(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" {
		http.Error(w, "email обязателен", 400)
		return
	}
	rec := s.store.DefaultClientMTU() - 80
	if rec < store.MTUMin {
		rec = store.MTUMin
	}
	writeJSON(w, map[string]any{"ok": true, "email": req.Email, "recommended": rec,
		"note": "клиентский путь меряется в приложении; recommended = дефолт с запасом на обфускацию",
		"min":  store.MTUMin, "max": store.MTUMax})
}

// reapplyNodeTunnel — переприменить текущий xray-транспорт ноды с актуальным MTU
// (оба конца атомарно, без смены транспорта/ключей). AWG-каскад — отдельный механизм.
func (s *Server) reapplyNodeTunnel(nodeID string) error {
	// Startup MTU reconciliation does not pass through the HTTP job guard.
	unlock, err := s.nodesAPI().LockNodeChange(nodeID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.mtuDNSReady(nodeID); err != nil {
		return err
	}
	var host, tr, tunnelCfg string
	var port int
	if err := s.store.DB().QueryRow(`SELECT host,port,tunnel,tunnel_cfg FROM nodes WHERE id=?`, nodeID).Scan(&host, &port, &tr, &tunnelCfg); err != nil {
		return fmt.Errorf("нода не найдена: %w", err)
	}
	if tr == "awg" {
		return nil
	}
	if tr == "" {
		return fmt.Errorf("туннель ноды ещё не настроен")
	}
	tp := s.paramsFromCfg(tr, host, port, tunnelCfg)
	tp.MTU = s.store.NodeMTU(nodeID)
	return s.applyTunnelBothEnds(nodeID, host, tp)
}

// paramsFromCfg — собрать tunnel.Params из сохранённого tunnel_cfg (без перегенерации ключей).
func (s *Server) paramsFromCfg(tr, host string, port int, tunnelCfg string) tunnel.Params {
	var tc map[string]any
	unmarshalJSONLogged([]byte(tunnelCfg), &tc)
	str := func(k string) string { v, _ := tc[k].(string); return v }
	tp := tunnel.Params{Transport: canonicalTransport(tr), Host: host, ExplicitFamily: true, Port: port,
		UUID: str("uuid"), SNI: str("sni"), PublicKey: str("publicKey"), ShortID: str("shortId"),
		Hy2Pass: str("hy2Pass"), Hy2Obfs: str("hy2Obfs"), Path: str("path"), ServiceName: str("serviceName")}
	if site := str("siteName"); site != "" && strings.EqualFold(site, host) {
		tp.SiteName = site
		tp.LegacySNI, _ = tc["legacySNI"].(bool)
	}
	if tp.SNI == "" {
		tp.SNI = host
	}
	if tp.Transport == tunnel.WSTLS || tp.Transport == tunnel.GRPCTLS || tp.Transport == tunnel.Hysteria2 {
		tp.TLSCert = "/etc/letsencrypt/live/" + tp.SNI + "/fullchain.pem"
		tp.TLSKey = "/etc/letsencrypt/live/" + tp.SNI + "/privkey.pem"
	}
	// REALITY priv key хранится в tunnel_cfg для перегенерации inbound.
	// УРОК: старые ноды provision-ены ДО сохранения privateKey → пустой ключ → crash-loop
	// ноды (empty privateKey). Если пуст — пробуем достать из живого конфига ноды.
	tp.PrivateKey = str("privateKey")
	if tp.PrivateKey == "" && (tp.Transport == tunnel.TCPReality || tp.Transport == tunnel.XHTTPReality) {
		tp.PrivateKey = s.readNodeRealityPriv(host)
	}
	return tp
}

// readNodeRealityPriv — достать privateKey из живого конфига ноды (fallback для старых нод).
func (s *Server) readNodeRealityPriv(host string) string {
	out, err := s.sshToNode(host, `python3 -c "import json;c=json.load(open('/usr/local/etc/xray/config.json'));print(next((i.get('streamSettings',{}).get('realitySettings',{}).get('privateKey','') for i in c['inbounds'] if i.get('streamSettings',{}).get('realitySettings',{}).get('privateKey','')),''))"`)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// applyTunnelBothEnds — применить конфиг туннеля на ОБА конца (нода inbound + мастер outbound)
// с проверкой is-active и откатом к исходному файлу ноды при провале.
func (s *Server) applyTunnelBothEnds(nodeID, host string, tp tunnel.Params) error {
	// guard: REALITY без privateKey = crash-loop ноды (empty privateKey). Не применяем.
	if (tp.Transport == tunnel.TCPReality || tp.Transport == tunnel.XHTTPReality) && tp.PrivateKey == "" {
		return fmt.Errorf("REALITY privateKey неизвестен (старая нода) — включите «Перегенерировать ключи»")
	}
	if err := s.mtuDNSReady(nodeID); err != nil {
		return err
	}
	// last_good_cfg may predate a separately confirmed DNS change.
	prev, err := s.sshToNode(host, `cat /usr/local/etc/xray/config.json`)
	if err != nil {
		return errors.New("не удалось сохранить конфигурацию ноды")
	}
	a := s.nodesAPI()
	servers, err := a.NodeExitDNS(nodeID, host, prev)
	if err != nil {
		return err
	}
	nodeCfg := s.buildNodeConfig(tp, servers...)
	if nodeCfg == "" {
		return errors.New("не удалось собрать конфиг ноды")
	}
	var original map[string]json.RawMessage
	if json.Unmarshal([]byte(prev), &original) != nil {
		return errors.New("не удалось проверить DNS ноды")
	}
	if original["dns"] == nil {
		// A legacy node without a DNS section must remain without one.
		var cfg map[string]json.RawMessage
		if err := json.Unmarshal([]byte(nodeCfg), &cfg); err != nil {
			return err
		}
		delete(cfg, "dns")
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		nodeCfg = string(raw)
	}
	before, err := a.MasterSnapshot()
	if err != nil {
		return err
	}
	mob, err := tp.MasterOutbound(nodeID)
	if err != nil {
		return err
	}
	masterAttempted := false
	err = a.ExchangeNodeMTU(nodeID, host, prev, nodeCfg, func() error {
		current, err := s.sshToNode(host, `cat /usr/local/etc/xray/config.json`)
		if err != nil {
			return errors.New("конфигурация ноды не перечитана")
		}
		if tp.MTUSupported() {
			if err := verifyConfigMTU([]byte(current), "inbounds", "vless-tunnel", tp); err != nil {
				return fmt.Errorf("проверка входящего подключения на ноде: %w", err)
			}
		}
		if current != nodeCfg || s.store.NodeMTU(nodeID) != tp.MTU {
			return errors.New("изменение конфигурации ноды не подтверждено")
		}
		masterAttempted = true
		if err := s.rewriteOutboundIf(nodeID, mob, before); err != nil {
			return fmt.Errorf("мастер: %w", err)
		}
		written, err := a.MasterSnapshot()
		if err != nil {
			return err
		}
		if tp.MTUSupported() {
			return verifyConfigMTU(written, "outbounds", nodeID, tp)
		}
		return nil
	})
	if err != nil {
		if masterAttempted && !errors.Is(err, nodesapi.ErrMTUOutcomeUnknown) {
			if restoreErr := s.restoreMasterOutbound(nodeID, before, mob); restoreErr != nil {
				return errors.Join(err, errors.New("откат мастера не подтверждён"))
			}
		}
		return err
	}
	s.store.SetNodeLastGoodCfg(nodeID, nodeCfg)
	s.syncFirewall()
	return nil
}

func (s *Server) buildNodeConfig(tp tunnel.Params, servers ...string) string {
	b, err := nodesapi.BuildNodeConfig(tp, servers)
	if err != nil {
		return ""
	}
	return string(b)
}

// deliverNodeConfig — единая доставка xray-конфига на ноду ЧЕРЕЗ АГЕНТА (POST /xray).
// Принцип проекта: «всё единообразно, если есть агент — переиспользуем код».
// Агент валидирует (xray run -test) → применяет → откат при провале. SSH-fallback для нод без агента.
func (s *Server) deliverNodeConfig(nodeID, host, cfg string) error {
	token := s.agentToken(nodeID)
	if token != "" {
		// конфиг base64 → на ноде python формирует JSON-тело (без экранирования в shell)
		b64 := base64.StdEncoding.EncodeToString([]byte(cfg))
		remote := fmt.Sprintf(`echo '%s' | base64 -d > /tmp/xray-agent-cfg.json; python3 -c 'import json;print(json.dumps({"action":"apply","config":open("/tmp/xray-agent-cfg.json").read()}))' > /tmp/xray-agent-body.json; curl -s --max-time 25 -X POST -H 'X-Agent-Token: %s' -H 'Content-Type: application/json' -d @/tmp/xray-agent-body.json http://127.0.0.1:9101/xray; rm -f /tmp/xray-agent-cfg.json /tmp/xray-agent-body.json`, b64, token)
		out, err := s.sshToNode(host, remote)
		if err == nil {
			var resp map[string]any
			if unmarshalJSONLogged([]byte(strings.TrimSpace(out)), &resp) == nil {
				if ok, _ := resp["ok"].(bool); ok {
					return nil
				}
				if e, _ := resp["error"].(string); e != "" {
					return fmt.Errorf("агент: %s", e)
				}
			}
		}
		// агент не ответил/ошибка — fallback на SSH ниже (нода могла быть без агента)
	}
	return s.deliverNodeConfigSSH(host, cfg)
}

// deliverNodeConfigSSH — legacy-доставка по SSH (fallback для нод без агента).
// SEC-04: конфиг доставляется base64-обёрткой (echo '<b64>' | base64 -d > file),
// НЕ heredoc — SNI/path/serviceName внутри JSON могли разорвать heredoc-маркер
// и выполнить произвольные команды на ноде. Base64-алфавит shell-безопасен.
func (s *Server) deliverNodeConfigSSH(host, cfg string) error {
	b64 := base64.StdEncoding.EncodeToString([]byte(cfg))
	cmd := fmt.Sprintf("mkdir -p /usr/local/etc/xray && echo '%s' | base64 -d > /usr/local/etc/xray/config.json\nsystemctl restart xray; for i in 1 2 3 4 5 6; do sleep 1; st=$(systemctl is-active xray); if [ \"$st\" = active ]; then echo active; exit 0; fi; done; systemctl is-active xray", b64)
	out, err := s.sshToNode(host, cmd)
	if err != nil || strings.TrimSpace(out) != "active" {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

// verifyConfigMTU — перечитывает конфиг (мастер или нода) и проверяет, что у
// элемента section (outbounds/inbounds) с тегом tag реально стоит sockopt.tcpMaxSeg
// для заданного адреса. A-01: ядро Xray не имеет поля sockopt.mtu — readback по
// `mtu` доказывал лишь присутствие поля в JSON, а не применение ядром.
// MTU=0 означает сброс (tcpMaxSeg не должен присутствовать).
func verifyConfigMTU(data []byte, section, tag string, tp tunnel.Params) error {
	var cfg map[string]any
	if err := unmarshalJSONLogged(data, &cfg); err != nil {
		return fmt.Errorf("config не парсится: %w", err)
	}
	items, _ := cfg[section].([]any)
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok || m["tag"] != tag {
			continue
		}
		st, _ := m["streamSettings"].(map[string]any)
		sock, _ := st["sockopt"].(map[string]any)
		gotMSS := 0
		if v, ok := sock["tcpMaxSeg"].(float64); ok {
			gotMSS = int(v)
		}
		if tp.MTU == 0 {
			if gotMSS != 0 {
				return fmt.Errorf("ожидался сброс MTU, в конфиге tcpMaxSeg=%d", gotMSS)
			}
			return nil
		}
		wantMSS := tp.TCPMSS()
		if gotMSS != wantMSS {
			return fmt.Errorf("в конфиге tcpMaxSeg=%d, ожидалось %d (MTU %d)", gotMSS, wantMSS, tp.MTU)
		}
		return nil
	}
	return fmt.Errorf("%s %q не найден в конфиге", section, tag)
}
