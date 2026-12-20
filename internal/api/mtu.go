package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"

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
	if req.Node != nil && *req.Node != s.store.DefaultNodeMTU() {
		s.pathGuard.Lock()
		defer s.pathGuard.Unlock()
		nodes, err := s.store.AllNodesFull()
		if err != nil {
			http.Error(w, "Не удалось проверить маршруты", 503)
			return
		}
		for _, n := range nodes {
			if !n.Enabled || n.MTU != 0 {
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
	if req.Node != nil && *req.Node != s.store.DefaultNodeMTU() {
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

// reapplyInheritingNodes — A-31: повторно применить туннель к нодам с mtu=0
// (наследуют глобальный дефолт) после смены DefaultNodeMTU. AWG-каскад и
// xray-транспорт обрабатываются reapplyNodeTunnel/reapplyAWGCascade. Ошибки
// per-node логируются событием, не прерывая остальные ноды.
func (s *Server) reapplyInheritingNodes() {
	all, err := s.store.AllNodesFull()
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
		ID  string `json:"id"`
		MTU int    `json:"mtu"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	if req.MTU != 0 && (req.MTU < store.MTUMin || req.MTU > store.MTUMax) {
		http.Error(w, fmt.Sprintf("mtu: %d..%d (0=дефолт)", store.MTUMin, store.MTUMax), 400)
		return
	}
	if surveyRunning(req.ID) {
		http.Error(w, "идёт проверка транспортов ноды — дождитесь её завершения", http.StatusConflict)
		return
	}
	var previous int
	if err := s.store.DB().QueryRow(`SELECT mtu FROM nodes WHERE id=?`, req.ID).Scan(&previous); err != nil {
		http.Error(w, "нода не найдена", http.StatusNotFound)
		return
	}
	// оптимистично кладём MTU в БД (UI сразу видит новое значение в /api/nodes);
	// при провале apply горутина откатит к previous (как бывший синхронный путь).
	s.store.SetNodeMTU(req.ID, req.MTU)
	jobID, ok := s.startApplyJob(req.ID, "mtu", func() error {
		applyErr := s.reapplyNodeTunnel(req.ID)
		s.reapplyAWGCascade(req.ID)
		if applyErr != nil {
			// откат: возвращаем previous в БД и переприменяем, чтобы конфиг совпал.
			s.store.SetNodeMTU(req.ID, previous)
			_ = s.reapplyNodeTunnel(req.ID)
			s.reapplyAWGCascade(req.ID)
			s.store.AddEvent("mtu", "error", fmt.Sprintf("нода %s: %v", req.ID, applyErr), fmt.Sprintf(`{"node":%q}`, req.ID))
			return applyErr
		}
		effective := s.store.NodeMTU(req.ID)
		// A-01: честное событие. TCP-транспорты — MTU применён (tcpMaxSeg проверен).
		// Hysteria2 (UDP) — ядро не поддерживает udpMTU; не пишем ложный «проверен».
		var trStr string
		s.store.DB().QueryRow(`SELECT tunnel FROM nodes WHERE id=?`, req.ID).Scan(&trStr)
		tp := s.paramsFromCfg(trStr, "", 0, "")
		if !tp.MTUSupported() && effective > 0 {
			s.store.AddEvent("mtu", "warn",
				fmt.Sprintf("нода %s: транспорт %s не поддерживает MTU в конфиге Xray (UDP; udpMTU отсутствует) — значение %d сохранено в БД, но не применяется",
					req.ID, tp.Transport, effective),
				fmt.Sprintf(`{"node":%q}`, req.ID))
		} else {
			s.store.AddEvent("mtu", "ok", fmt.Sprintf("нода %s: MTU → %d проверен на обоих концах (tcpMaxSeg=%d)", req.ID, effective, effective-40), fmt.Sprintf(`{"node":%q}`, req.ID))
		}
		// зафиксируем итог для status-эндпоинта
		applyJobsMu.Lock()
		if j := applyJobs[req.ID]; j != nil {
			j.mu.Lock()
			j.mtu = effective
			j.mu.Unlock()
		}
		applyJobsMu.Unlock()
		return nil
	})
	if !ok {
		// откатываем оптимистичную запись — apply уже идёт, новую не запускаем
		s.store.SetNodeMTU(req.ID, previous)
		http.Error(w, "применение для этой ноды уже идёт — дождитесь завершения", http.StatusConflict)
		return
	}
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
	s.store.SetClientMTU(req.Email, req.MTU)
	s.store.AddEvent("mtu", "ok", fmt.Sprintf("клиент %s: MTU → %d", req.Email, req.MTU), "{}")
	writeJSON(w, map[string]any{"ok": true, "email": req.Email, "mtu": s.store.ClientMTU(req.Email)})
}

// POST /api/nodes/mtu-probe {id} — подобрать MTU каскада: DF-пинги мастер→нода,
// бинарный поиск максимального проходящего. recommended = path - запас на обфускацию.
func (s *Server) probeNodeMTU(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host string
	if err := s.store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, req.ID).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	lo, hi := store.MTUMin, store.MTUMax
	// Поиск вынесен в internal/mtuprobe: чистая логика + счётчик успешных проб.
	// Inspect the selected transport address, never change the SSH host.
	slot := s.pathSlot(req.ID)
	slot.mu.Lock()
	if slot.endpoint != "" {
		host = slot.endpoint
	}
	slot.mu.Unlock()
	overhead := pathPingOverhead(host)
	best, successes := mtuprobe.Search(lo, hi, func(mtu int) bool {
		return s.pingDF(host, mtu-overhead)
	})
	// R-18: best инициализирован минимумом, поэтому при полном провале пингов
	// возвращался «path_mtu = min» с ok=true. Нет успешных пингов — нет измерения.
	if successes == 0 {
		s.store.AddEvent("mtu", "error",
			fmt.Sprintf("нода %s: проба MTU — ни один DF-пинг не прошёл (ICMP заблокирован или нода недоступна)", req.ID),
			fmt.Sprintf(`{"node":%q}`, req.ID))
		writeJSON(w, map[string]any{"ok": false, "id": req.ID, "path_mtu": 0,
			"error": "ни один DF-пинг не прошёл — MTU не измерен", "min": store.MTUMin, "max": store.MTUMax})
		return
	}
	rec := best - 80 // запас на AWG padding/trailers
	if rec < store.MTUMin {
		rec = store.MTUMin
	}
	writeJSON(w, map[string]any{"ok": true, "id": req.ID, "path_mtu": best, "recommended": rec, "min": store.MTUMin, "max": store.MTUMax})
}

// pingDF — DF-пинг payload-размера (не фрагментировать). true = прошёл.
func (s *Server) pingDF(host string, payload int) bool {
	out, err := exec.Command("ping", "-M", "do", "-c", "1", "-W", "2", "-s", strconv.Itoa(payload), host).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "bytes from")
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
	if err := s.applyTunnelBothEnds(nodeID, host, tp); err != nil {
		return err
	}
	out, err := s.sshToNode(host, `cat /usr/local/etc/xray/config.json`)
	if err != nil {
		return fmt.Errorf("нода: config не перечитан: %w", err)
	}
	// A-01: Hysteria2 (UDP) не применяет MTU через конфиг — верификация tcpMaxSeg
	// к нему неприменима. Транспорт применён корректно; MTU честно помечен ниже.
	if !tp.MTUSupported() {
		return nil
	}
	if err := verifyConfigMTU([]byte(out), "inbounds", "vless-tunnel", tp.MTU); err != nil {
		return fmt.Errorf("проверка входящего подключения на ноде: %w", err)
	}
	return nil
}

// paramsFromCfg — собрать tunnel.Params из сохранённого tunnel_cfg (без перегенерации ключей).
func (s *Server) paramsFromCfg(tr, host string, port int, tunnelCfg string) tunnel.Params {
	var tc map[string]any
	unmarshalJSONLogged([]byte(tunnelCfg), &tc)
	str := func(k string) string { v, _ := tc[k].(string); return v }
	tp := tunnel.Params{Transport: canonicalTransport(tr), Host: host, Port: port,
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
// атомарно, с проверкой is-active и откатом ноды к last_good_cfg при провале.
func (s *Server) applyTunnelBothEnds(nodeID, host string, tp tunnel.Params) error {
	// guard: REALITY без privateKey = crash-loop ноды (empty privateKey). Не применяем.
	if (tp.Transport == tunnel.TCPReality || tp.Transport == tunnel.XHTTPReality) && tp.PrivateKey == "" {
		return fmt.Errorf("REALITY privateKey неизвестен (старая нода) — включите «Перегенерировать ключи»")
	}
	nodeCfg := s.buildNodeConfig(tp)
	if nodeCfg == "" {
		return fmt.Errorf("не удалось собрать конфиг ноды")
	}
	prev := s.store.NodeLastGoodCfg(nodeID)
	if err := s.deliverNodeConfig(nodeID, host, nodeCfg); err != nil {
		if prev != "" {
			s.deliverNodeConfig(nodeID, host, prev)
		} // откат
		return fmt.Errorf("нода: конфиг не применился (откат): %w", err)
	}
	s.store.SetNodeLastGoodCfg(nodeID, nodeCfg)
	if err := s.replaceMasterOutbound(nodeID, tp); err != nil {
		if prev != "" {
			_ = s.deliverNodeConfig(nodeID, host, prev)
			s.store.SetNodeLastGoodCfg(nodeID, prev)
		}
		return fmt.Errorf("мастер: %w", err)
	}
	s.syncFirewall()
	return nil
}

// buildNodeConfig — JSON конфига ноды из params.
func (s *Server) buildNodeConfig(tp tunnel.Params) string {
	ib, err := tp.NodeInbound()
	if err != nil {
		return ""
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"dns":       ipv4OnlyDNS(), // аудит #10: IPv6 ноды мёртв — только A-записи
		"inbounds":  []any{ib},
		"outbounds": []any{freedomIPv4("direct"), map[string]any{"tag": "blackhole", "protocol": "blackhole"}},
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": []any{map[string]any{"type": "field", "port": "0-65535", "outboundTag": "direct"}}},
	}
	b := marshalJSONIndentLogged(cfg)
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
// (= MTU-40 для IPv4). A-01: ядро Xray не имеет поля sockopt.mtu — readback по
// `mtu` доказывал лишь присутствие поля в JSON, а не применение ядром.
// wantMTU=0 означает сброс (tcpMaxSeg не должен присутствовать).
func verifyConfigMTU(data []byte, section, tag string, wantMTU int) error {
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
		if wantMTU == 0 {
			if gotMSS != 0 {
				return fmt.Errorf("ожидался сброс MTU, в конфиге tcpMaxSeg=%d", gotMSS)
			}
			return nil
		}
		wantMSS := wantMTU - 40
		if gotMSS != wantMSS {
			return fmt.Errorf("в конфиге tcpMaxSeg=%d, ожидалось %d (MTU %d)", gotMSS, wantMSS, wantMTU)
		}
		return nil
	}
	return fmt.Errorf("%s %q не найден в конфиге", section, tag)
}
