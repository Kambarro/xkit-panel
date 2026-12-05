package nodesapi

// transport.go — смена каскадного транспорта существующей ноды (шаг 2.7):
// inbound ноды (агент с валидацией и откатом, SSH-fallback) + outbound мастера,
// атомарно с откатом при провале любой стороны (A-11, R-05). Асинхронно через
// job: хендлер отдаёт 202 + job_id, UI поллит статус. Ядро ApplyTransport
// остаётся синхронным — его зовёт survey.

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
)

func (a *API) masterSnapshot() ([]byte, error) {
	if a.MasterSnapshot == nil {
		return nil, fmt.Errorf("чтение мастер-конфига недоступно")
	}
	return a.MasterSnapshot()
}

func (a *API) writeMasterConfig(data []byte) error {
	if a.WriteMasterConfig == nil {
		return fmt.Errorf("запись мастер-конфига недоступна")
	}
	return a.WriteMasterConfig(data)
}

func (a *API) verifyMTU(cfg []byte, section, tag string, mtu int) error {
	if a.VerifyMTU == nil {
		return nil
	}
	return a.VerifyMTU(cfg, section, tag, mtu)
}

func (a *API) ipv4OnlyDNS() map[string]any {
	if a.IPv4OnlyDNS == nil {
		return map[string]any{}
	}
	return a.IPv4OnlyDNS()
}

func (a *API) freedomIPv4(tag string) map[string]any {
	if a.FreedomIPv4 == nil {
		return map[string]any{"tag": tag, "protocol": "freedom"}
	}
	return a.FreedomIPv4(tag)
}

func (a *API) awgState(nodeID string) (bool, int) {
	if a.AWGState == nil {
		return false, 0
	}
	return a.AWGState(nodeID)
}

func (a *API) startAWG(nodeID, host string, awgPort int) error {
	if a.StartAWG == nil {
		return fmt.Errorf("AWG-каскад недоступен")
	}
	return a.StartAWG(nodeID, host, awgPort)
}

func (a *API) stopAWGPersist(nodeID string) {
	if a.StopAWGPersist != nil {
		a.StopAWGPersist(nodeID)
	}
}

func (a *API) startApplyJob(nodeID, kind string, run func() error) (string, bool) {
	if a.StartApplyJob == nil {
		return "", false
	}
	return a.StartApplyJob(nodeID, kind, run)
}

func (a *API) setJobTransport(nodeID, tr string) {
	if a.SetJobTransport != nil {
		a.SetJobTransport(nodeID, tr)
	}
}

// POST /api/nodes/transport {id, transport} — сменить каскадный транспорт СУЩЕСТВУЮЩЕЙ ноды
// без пересоздания. Перегенерирует inbound ноды + outbound мастера, горячо.
// Поддерживает весь кит xray: tcp-reality/xhttp-reality/ws-tls/grpc-tls/hysteria2.
// УРОК (владелец): «на нодах также должны ставиться протоколы... потом тестировать тунели».
//
// АСИНХРОННО (задача 1.2.4 #1): смена транспорта = SSH+gRPC на оба конца + TLS/ключи —
// 60–90с, клиент отваливался по таймауту. Хендлер возвращает 202 + job_id; UI поллит
// GET /api/nodes/apply-status?id= до status=applied. applyTransport (ядро) остался
// синхронным — его зовут survey транспортов и обязан дождаться результата.
func (a *API) ChangeTransport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        string `json:"id"`
		Transport string `json:"transport"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" || req.Transport == "" {
		http.Error(w, "id и transport обязательны", 400)
		return
	}
	// нормализуем транспорт
	tr := tunnel.TCPReality
	switch req.Transport {
	case "xhttp", "xhttp-reality":
		tr = tunnel.XHTTPReality
	case "ws", "ws-tls":
		tr = tunnel.WSTLS
	case "grpc", "grpc-tls":
		tr = tunnel.GRPCTLS
	case "hysteria2", "hy2":
		tr = tunnel.Hysteria2
	case "reality", "tcp", "tcp-reality":
		tr = tunnel.TCPReality
	default:
		http.Error(w, "неизвестный транспорт: "+req.Transport, 400)
		return
	}
	// survey транспортов этой ноды уже крутится — смена транспорта сломает замеры
	if a.surveyRunning(req.ID) {
		http.Error(w, "идёт survey транспортов ноды — дождитесь завершения", http.StatusConflict)
		return
	}
	jobID, ok := a.startApplyJob(req.ID, "transport", func() error {
		if err := a.ApplyTransport(req.ID, tr); err != nil {
			a.Store.AddEvent("node_transport", "error", fmt.Sprintf("нода %s: смена транспорта %s: %v", req.ID, tr, err), fmt.Sprintf(`{"node":%q}`, req.ID))
			return err
		}
		a.Store.AddEvent("node_transport", "ok", fmt.Sprintf("нода %s: транспорт → %s", req.ID, tr), fmt.Sprintf(`{"node":%q}`, req.ID))
		a.setJobTransport(req.ID, string(tr))
		return nil
	})
	if !ok {
		http.Error(w, "применение для этой ноды уже идёт — дождитесь завершения", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": req.ID, "status": "pending", "job_id": jobID, "transport": string(tr)})
}

// applyTransport — переиспользуемое ядро смены каскадного транспорта (HTTP-хендлер
// и survey транспортов вызывают один код-путь). Применяет кандидат на ОБА конца:
// inbound ноды (агент с валидацией+откатом, SSH-fallback) + outbound мастера,
// обновляет nodes.tunnel/tunnel_cfg, открывает порт на ноде. Ключи транспортов
// генерируются заново (как при ручной смене); для ВОССТАНОВления оригинала survey
// использует paramsFromCfg + applyTunnelBothEnds (без перегенерации).
func (a *API) ApplyTransport(nodeID string, tr tunnel.Transport) error {
	var host string
	var port int
	var tunnelCfg string
	var prevTunnel string
	if err := a.Store.DB().QueryRow(`SELECT host,port,tunnel,tunnel_cfg FROM nodes WHERE id=?`, nodeID).Scan(&host, &port, &prevTunnel, &tunnelCfg); err != nil {
		return fmt.Errorf("нода не найдена")
	}
	// A-11: снимок прежнего состояния для отката при провале master side.
	// Прежде код менял node config + DB tunnel/tunnel_cfg + останавливал AWG,
	// и только затем replaceMasterOutbound; при ошибке мастера нода и БД уже
	// на новом транспорте, мастер — на старом (split-brain). Теперь при провале
	// мастера откатываем node config, DB и AWG к прежнему состоянию.
	prevLastGood := a.Store.NodeLastGoodCfg(nodeID)
	// R-05: снимок config.json мастера. Прежде откат возвращал ноду/БД/AWG,
	// но мастер оставался на НОВОМ outbound — split-brain в другую сторону.
	// Кросс-ревью 2026-12-04: снимок читается ПОД masterConfigMu, иначе конкурентный
	// писатель (тик applyRoutingRules) мог изменить файл между чтением и RMW, и
	// откат вернул бы устаревшее состояние.
	masterSnap, masterSnapErr := a.masterSnapshot()
	awgWasRunning, awgPort := a.awgState(nodeID)
	rollbackTransport := func(masterErr error) error {
		// node: вернуть прежний конфиг (старый транспорт)
		if prevLastGood != "" {
			a.DeliverNodeConfig(nodeID, host, prevLastGood)
		}
		a.Store.SetNodeLastGoodCfg(nodeID, prevLastGood)
		// DB: прежние tunnel/tunnel_cfg
		_ = a.exec(`UPDATE nodes SET tunnel=?, tunnel_cfg=? WHERE id=?`, prevTunnel, tunnelCfg, nodeID)
		// AWG: был запущен до смены — поднять заново
		if awgWasRunning {
			if e := a.startAWG(nodeID, host, awgPort); e != nil {
				a.Store.AddEvent("node_transport", "error",
					fmt.Sprintf("нода %s: откат AWG-каскада не удался: %v", nodeID, e),
					fmt.Sprintf(`{"node":%q}`, nodeID))
			}
		}
		// мастер: вернуть config.json к снимку (R-05)
		if masterSnapErr != nil {
			a.Store.AddEvent("node_transport", "error",
				fmt.Sprintf("нода %s: откат — снимок config.json мастера не прочитан: %v", nodeID, masterSnapErr),
				fmt.Sprintf(`{"node":%q}`, nodeID))
		} else {
			writeBackErr := a.writeMasterConfig(masterSnap)
			if writeBackErr != nil {
				a.Store.AddEvent("node_transport", "error",
					fmt.Sprintf("нода %s: откат master config не записан: %v", nodeID, writeBackErr),
					fmt.Sprintf(`{"node":%q}`, nodeID))
			} else if restartErr := a.restart(); restartErr != nil {
				a.Store.AddEvent("node_transport", "error",
					fmt.Sprintf("нода %s: master config восстановлен, но xray не перезапустился: %v", nodeID, restartErr),
					fmt.Sprintf(`{"node":%q}`, nodeID))
			}
		}
		return fmt.Errorf("мастер: %w (откат ноды/БД/AWG/конфига мастера выполнен)", masterErr)
	}
	// разберём существующий tunnel_cfg (uuid/sni/pub/sid)
	var tc map[string]any
	httpx.UnmarshalLogged([]byte(tunnelCfg), &tc)
	uuid, _ := tc["uuid"].(string)
	sni, _ := tc["sni"].(string)
	if sni == "" {
		sni = host
	}
	if uuid == "" {
		uuid = util.RandomHex(8) + "-" + util.RandomHex(4) + "-4" + util.RandomHex(3) + "-8" + util.RandomHex(3) + "-" + util.RandomHex(12)
	}
	tp := tunnel.Params{Transport: tr, Host: host, Port: port, UUID: uuid, SNI: sni, MTU: a.Store.NodeMTU(nodeID)}
	// REALITY: перегенерим ключи (новый транспорт — новые ключи)
	if tr == tunnel.TCPReality || tr == tunnel.XHTTPReality {
		priv, pub, err := a.genKeys()
		if err != nil {
			return fmt.Errorf("reality keys: %w", err)
		}
		tp.PrivateKey, tp.PublicKey, tp.ShortID = priv, pub, util.RandomHex(4)
	}
	// TLS транспорты: серт ноды (LE от домена ноды)
	if tr == tunnel.WSTLS || tr == tunnel.GRPCTLS || tr == tunnel.Hysteria2 {
		tp.TLSCert = "/etc/letsencrypt/live/" + sni + "/fullchain.pem"
		tp.TLSKey = "/etc/letsencrypt/live/" + sni + "/privkey.pem"
		if err := EnsureTLSCert(sni, func(remote string) (string, error) { return a.SSH(host, remote) }); err != nil {
			a.Store.AddEvent("node_tls", "error", err.Error(), fmt.Sprintf(`{"node":%q}`, nodeID))
			return err
		}
	}
	if tr == tunnel.Hysteria2 {
		tp.Hy2Pass = util.RandomHex(16)
		tp.Hy2Obfs = util.RandomHex(8)
	}
	// 1) новый inbound ноды
	nodeIB, err := tp.NodeInbound()
	if err != nil {
		return fmt.Errorf("tunnel config: %w", err)
	}
	nodeCfgMap := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"dns":       a.ipv4OnlyDNS(), // аудит #10: IPv6 ноды мёртв — только A-записи
		"inbounds":  []any{nodeIB},
		"outbounds": []any{a.freedomIPv4("direct"), map[string]any{"tag": "blackhole", "protocol": "blackhole"}},
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": []any{map[string]any{"type": "field", "port": "0-65535", "outboundTag": "direct"}}},
	}
	nodeCfgBytes := httpx.MarshalIndentLogged(nodeCfgMap)
	// единая доставка через агента (валидация+откат), SSH-fallback. Директива: единообразно.
	if err := a.DeliverNodeConfig(nodeID, host, string(nodeCfgBytes)); err != nil {
		return fmt.Errorf("нода: конфиг не применился: %w", err)
	}
	// УРОК (баг MTU): перечитываем config ноды и проверяем sockopt.mtu — иначе
	// событие «ok» писалось при незаписанном/чужом MTU. applyTransport и
	// reapplyNodeTunnel теперь проверяют оба конца одним кодом.
	nodeRB, err := a.SSH(host, `cat /usr/local/etc/xray/config.json`)
	if err != nil {
		return fmt.Errorf("нода: config не перечитан: %w", err)
	}
	// A-01: Hysteria2 (UDP) не применяет MTU через конфиг — верификация tcpMaxSeg
	// к нему неприменима (как в reapplyNodeTunnel). Транспорт применён корректно.
	if !tp.MTUSupported() {
		// skip MTU verify
	} else if err := a.verifyMTU([]byte(nodeRB), "inbounds", "vless-tunnel", tp.MTU); err != nil {
		return fmt.Errorf("проверка node inbound: %w", err)
	}
	a.Store.SetNodeLastGoodCfg(nodeID, string(nodeCfgBytes))
	// 2) обновим tunnel_cfg в БД
	newTC := map[string]any{"publicKey": tp.PublicKey, "privateKey": tp.PrivateKey, "shortId": tp.ShortID, "sni": sni, "uuid": uuid, "transport": string(tr)}
	if tr == tunnel.Hysteria2 {
		newTC["hy2Pass"] = tp.Hy2Pass
		newTC["hy2Obfs"] = tp.Hy2Obfs
	}
	tcBytes := httpx.MarshalLogged(newTC)
	// туннель применён на оба конца — БД обязана это отражать; иначе мастер и
	// нода живут по новому конфигу, а панель показывает старый tunnel_cfg.
	if err := a.exec(`UPDATE nodes SET tunnel=?, tunnel_cfg=?, health='alive' WHERE id=?`, string(tr), string(tcBytes), nodeID); err != nil {
		return fmt.Errorf("save tunnel_cfg: %w", err)
	}
	// 2.5) если для ноды был поднят AWG-каскад, его socks-outbound держит tag=nodeID.
	// Смена на xray-транспорт должна убрать socks, иначе он перекроет hysteria/ws/xhttp.
	a.stopAWGPersist(nodeID)
	// 3) заменим outbound мастера (удалить старый + добавить новый)
	// A-11: при провале master side откатываем node/DB/AWG к прежнему транспорту,
	// иначе нода и БД на новом транспорте, мастер — на старом (split-brain).
	if err := a.ReplaceMasterOutbound(nodeID, tp); err != nil {
		return rollbackTransport(err)
	}
	// 4) firewall ноды: порт мог сменить протокол (hysteria2=udp)
	nodeProto := "tcp"
	if tr == tunnel.Hysteria2 {
		nodeProto = "udp"
	}
	fwCmd := fmt.Sprintf("ufw allow %d/%s comment 'XKIT:node-tunnel' >/dev/null 2>&1; echo OK", port, nodeProto)
	a.SSH(host, fwCmd)
	a.syncFirewall()
	return nil
}

// replaceMasterOutbound — удалить старый outbound ноды + добавить новый (горячо
// через рестарт). ЕДИНАЯ точка сборки+записи: tp.MasterOutbound (ставит
// sockopt.mtu из store) → rewriteMasterOutbound (атомарная запись) →
// verifyConfigMTU (перечитанный config). Событие «ok» только после проверки.
func (a *API) ReplaceMasterOutbound(nodeID string, tp tunnel.Params) error {
	tp.MTU = a.Store.NodeMTU(nodeID)
	mob, err := tp.MasterOutbound(nodeID)
	if err != nil {
		return fmt.Errorf("outbound config: %w", err)
	}
	if err := a.rewriteMasterOutbound(nodeID, mob); err != nil {
		return fmt.Errorf("мастер: %w", err)
	}
	written, err := a.masterSnapshot()
	if err != nil {
		return fmt.Errorf("config не перечитан: %w", err)
	}
	// A-01: Hysteria2 (UDP) — MTU через конфиг не применяется, верификация
	// tcpMaxSeg неприменима (как на node-inbound).
	if tp.MTUSupported() {
		if err := a.verifyMTU(written, "outbounds", nodeID, tp.MTU); err != nil {
			return fmt.Errorf("проверка master outbound: %w", err)
		}
	}
	a.Store.AddEvent("node_transport", "ok", fmt.Sprintf("outbound %s (%s) обновлён на мастер", nodeID, tp.Transport), "{}")
	return nil
}

// rebuildConfigClients — пересобирает settings.clients всех user-inbound в config-файле
// из БД (effective set). УРОК (QA): gRPC AddUser не персистится в файл — при перезаписи
// config + рестарте клиенты терялись ("invalid request user id").
func (a *API) RebuildConfigClients(cfg map[string]any) {
	ibs, _ := a.Store.AllInbounds()
	clients, _ := a.Store.EnabledClients()
	inbounds, _ := cfg["inbounds"].([]any)
	for _, ibRaw := range inbounds {
		ib, ok := ibRaw.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := ib["tag"].(string)
		var spec *store.Inbound
		for i := range ibs {
			if ibs[i].Tag == tag {
				spec = &ibs[i]
				break
			}
		}
		if spec == nil || !a.userProto(spec.Protocol) {
			continue
		}
		var cls []any
		for _, cl := range clients {
			if !a.Store.ProtocolAllowed(cl.Email, tag) {
				continue
			}
			c := map[string]any{"email": cl.Email}
			switch spec.Protocol {
			case "vless":
				c["id"] = cl.UUID
				if (spec.Network == "tcp" || spec.Network == "") && (spec.Security == "reality" || spec.Security == "tls") {
					c["flow"] = "xtls-rprx-vision"
				}
			case "trojan":
				c["password"] = cl.UUID
			case "vmess":
				c["id"] = cl.UUID
			case "hysteria2", "hysteria":
				// УРОК (аудит #2): hy2 clients = {auth,email} (account.Auth), не id
				c["auth"] = cl.UUID
			}
			cls = append(cls, c)
		}
		if cls == nil {
			cls = []any{}
		}
		if settings, ok := ib["settings"].(map[string]any); ok {
			settings["clients"] = cls
		}
	}
}

func (a *API) rewriteMasterOutbound(nodeID string, mob map[string]any) error {
	if a.RewriteMasterOutbound == nil {
		return fmt.Errorf("запись outbound мастера недоступна")
	}
	return a.RewriteMasterOutbound(nodeID, mob)
}

func (a *API) userProto(proto string) bool {
	if a.UserProto == nil {
		return false
	}
	return a.UserProto(proto)
}
