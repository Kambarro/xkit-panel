package nodesapi

// transport.go — смена каскадного транспорта существующей ноды (шаг 2.7):
// inbound ноды (агент с валидацией и откатом, SSH-fallback) + outbound мастера,
// атомарно с откатом при провале любой стороны (A-11, R-05). Асинхронно через
// job: хендлер отдаёт 202 + job_id, UI поллит статус. Ядро ApplyTransport
// работает только при явной смене, не при сравнении.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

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

func (a *API) verifyMTU(cfg []byte, section, tag string, tp tunnel.Params) error {
	if a.VerifyMTU == nil {
		return nil
	}
	return a.VerifyMTU(cfg, section, tag, tp)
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

// CheckTransportChange keeps an unfinished installation out of all tunnel
// editors. A transport change must not turn a failed install into a usable row.
func (a *API) CheckTransportChange(id string) error {
	var pending, unique bool
	err := a.Store.DB().QueryRow(`SELECT health='provisioning' OR (health='down' AND tunnel_cfg=''),
		ssh_port BETWEEN 1 AND 65535 AND NOT EXISTS (SELECT 1 FROM nodes other WHERE other.id<>n.id AND lower(other.host)=lower(n.host))
		FROM nodes n WHERE id=?`, id).Scan(&pending, &unique)
	if err != nil || pending {
		return fmt.Errorf("установка ноды не подтверждена")
	}
	if !unique {
		return fmt.Errorf("неоднозначный адрес управления или неверный порт SSH")
	}
	if a.surveyRunning(id) {
		return fmt.Errorf("идёт проверка транспортов ноды — дождитесь её завершения")
	}
	return nil
}

// POST /api/nodes/transport {id, transport} — сменить каскадный транспорт СУЩЕСТВУЮЩЕЙ ноды
// без пересоздания. Перегенерирует inbound ноды + outbound мастера, горячо.
// Поддерживает весь кит xray: tcp-reality/xhttp-reality/ws-tls/grpc-tls/hysteria2.
// УРОК (владелец): «на нодах также должны ставиться протоколы... потом тестировать тунели».
//
// АСИНХРОННО (задача 1.2.4 #1): смена транспорта = SSH+gRPC на оба конца + TLS/ключи —
// 60–90с, клиент отваливался по таймауту. Хендлер возвращает 202 + job_id; UI поллит
// GET /api/nodes/apply-status?id= до status=applied.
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
	if err := a.CheckTransportChange(req.ID); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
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
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": req.ID, "status": "pending", "job_id": jobID, "kind": "transport", "transport": string(tr)})
}

// Switching a tunnel is not authorization to install packages, issue or renew certificates.
func (a *API) existingTunnelCertificate(host, sni string) error {
	if !camoDomainOK(sni) {
		return errors.New("TLS требует домен ноды с действующим сертификатом")
	}
	cmd := `dir=/etc/letsencrypt/live/` + ShellQuote(sni) + `
[ -s "$dir/fullchain.pem" ] && [ -s "$dir/privkey.pem" ] && openssl x509 -in "$dir/fullchain.pem" -noout -checkend 0 >/dev/null && echo TLS_CERT_OK`
	out, e := a.SSH(host, cmd)
	if e != nil || strings.TrimSpace(out) != "TLS_CERT_OK" {
		return errors.New("не подтверждён существующий сертификат домена ноды")
	}
	return nil
}

// ApplyTransport меняет рабочую конфигурацию на ОБОИХ концах:
// inbound ноды (агент с валидацией+откатом, SSH-fallback) + outbound мастера,
// обновляет nodes.tunnel/tunnel_cfg, открывает порт на ноде. Ключи транспортов
// генерируются заново. Для диагностики этот путь использовать нельзя.
func (a *API) ApplyTransport(nodeID string, tr tunnel.Transport) error {
	unlock, err := a.LockNodeChange(nodeID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := a.CheckTransportChange(nodeID); err != nil {
		return err
	}
	var host string
	var port int
	var tunnelCfg string
	var prevTunnel, prevHealth string
	if err := a.Store.DB().QueryRow(`SELECT host,port,tunnel,tunnel_cfg,health FROM nodes WHERE id=?`, nodeID).Scan(&host, &port, &prevTunnel, &tunnelCfg, &prevHealth); err != nil {
		return fmt.Errorf("нода не найдена")
	}
	// UDP does not own the HTTPS socket, even if it uses the same port number.
	oldTCP := port
	if usesUDP(prevTunnel) {
		oldTCP = 0
	}
	if err := a.protectWebPorts(nodeID, host, oldTCP, port, tr); err != nil {
		return err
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
	tp := tunnel.Params{Transport: tr, Host: host, ExplicitFamily: true, Port: port, UUID: uuid, SNI: sni, MTU: a.Store.NodeMTU(nodeID)}
	managedSite := inheritSite(&tp, tunnelCfg)
	if err := a.checkTransportSite(nodeID, managedSite); err != nil {
		return err
	}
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
		if err := a.existingTunnelCertificate(host, sni); err != nil {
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
	if err := a.EnsureTunnelAccess(nodeID, host, port, tr); err != nil {
		return err
	}
	// Старые установки могут не иметь last_good_cfg. Для отката нужна
	// именно текущая конфигурация до первой записи, не кэш прошлой операции.
	const readConfig = `cat /usr/local/etc/xray/config.json`
	previous, err := a.SSH(host, readConfig)
	if err != nil || !json.Valid([]byte(previous)) {
		return fmt.Errorf("не удалось сохранить конфигурацию ноды перед сменой транспорта")
	}
	masterSnap, err := a.masterSnapshot()
	if err != nil || !json.Valid(masterSnap) || a.RestoreMasterOutbound == nil {
		return fmt.Errorf("не удалось сохранить конфигурацию мастера перед сменой транспорта")
	}
	expected, err := tp.MasterOutbound(nodeID)
	if err != nil {
		return err
	}
	restoreNode := func(cause error) error {
		if err := a.DeliverNodeConfig(nodeID, host, previous); err != nil {
			return errors.Join(cause, fmt.Errorf("откат ноды не подтверждён: %w", err))
		}
		return cause
	}
	// единая доставка через агента (валидация+откат), SSH-fallback. Директива: единообразно.
	if err := a.DeliverNodeConfig(nodeID, host, string(nodeCfgBytes)); err != nil {
		return restoreNode(fmt.Errorf("нода: конфиг не применился: %w", err))
	}
	// УРОК (баг MTU): перечитываем config ноды и проверяем sockopt.mtu — иначе
	// событие «ok» писалось при незаписанном/чужом MTU. applyTransport и
	// reapplyNodeTunnel теперь проверяют оба конца одним кодом.
	nodeRB, err := a.SSH(host, readConfig)
	if err != nil {
		return restoreNode(fmt.Errorf("нода: config не перечитан: %w", err))
	}
	if !bytes.Equal(bytes.TrimSpace([]byte(nodeRB)), bytes.TrimSpace(nodeCfgBytes)) {
		return restoreNode(errors.New("конфигурация ноды не совпала с отправленной"))
	}
	// A-01: Hysteria2 (UDP) не применяет MTU через конфиг — верификация tcpMaxSeg
	// к нему неприменима (как в reapplyNodeTunnel). Транспорт применён корректно.
	if !tp.MTUSupported() {
		// skip MTU verify
	} else if err := a.verifyMTU([]byte(nodeRB), "inbounds", "vless-tunnel", tp); err != nil {
		return restoreNode(fmt.Errorf("проверка входящего подключения на ноде: %w", err))
	}
	// 2) обновим tunnel_cfg в БД
	newTC := map[string]any{"publicKey": tp.PublicKey, "privateKey": tp.PrivateKey, "shortId": tp.ShortID, "sni": sni, "uuid": uuid, "transport": string(tr)}
	recordSite(newTC, tp)
	if managedSite && tp.SiteName == "" {
		newTC["siteManaged"] = true
	}
	if tr == tunnel.Hysteria2 {
		newTC["hy2Pass"] = tp.Hy2Pass
		newTC["hy2Obfs"] = tp.Hy2Obfs
	}
	tcBytes := httpx.MarshalLogged(newTC)
	// туннель применён на оба конца — БД обязана это отражать; иначе мастер и
	// нода живут по новому конфигу, а панель показывает старый tunnel_cfg.
	save := func(next, cfg, health, expected, oldCfg string) error {
		result, e := a.Store.DB().Exec(`UPDATE nodes SET tunnel=?,tunnel_cfg=?,health=? WHERE id=? AND host=? AND port=? AND tunnel=? AND tunnel_cfg=?`, next, cfg, health, nodeID, host, port, expected, oldCfg)
		if e != nil {
			return e
		}
		if rows, e := result.RowsAffected(); e != nil || rows != 1 {
			return errors.New("параметры ноды изменены")
		}
		return nil
	}
	if err := save(string(tr), string(tcBytes), "alive", prevTunnel, tunnelCfg); err != nil {
		return restoreNode(fmt.Errorf("save tunnel_cfg: %w", err))
	}
	// AWG остаётся запущенным до успешной замены его outbound. Преждевременная
	// остановка удаляет также ключи каскада и мешает восстановлению мастера.
	// Не перечитываем общий MTU после записи ноды. При откате сравниваем
	// с тем же outbound, который передали на запись, даже если изменился дефолт.
	err = a.applyMasterOutbound(nodeID, tp, expected)
	if err == nil {
		err = a.checkTransportSite(nodeID, managedSite)
	}
	if err != nil {
		cause := restoreNode(err)
		if e := save(prevTunnel, tunnelCfg, prevHealth, string(tr), string(tcBytes)); e != nil {
			cause = errors.Join(cause, fmt.Errorf("откат БД не подтверждён: %w", e))
		}
		if e := a.RestoreMasterOutbound(nodeID, masterSnap, expected); e != nil {
			return errors.Join(cause, fmt.Errorf("откат конфигурации мастера: %w", e))
		}
		return cause
	}
	a.Store.SetNodeLastGoodCfg(nodeID, string(nodeCfgBytes))
	a.stopAWGPersist(nodeID)
	a.syncFirewall()
	return nil
}

// ReplaceMasterOutbound берёт актуальный MTU для отдельной замены outbound.
func (a *API) ReplaceMasterOutbound(nodeID string, tp tunnel.Params) error {
	tp.MTU = a.Store.NodeMTU(nodeID)
	tp.ExplicitFamily = true
	mob, err := tp.MasterOutbound(nodeID)
	if err != nil {
		return fmt.Errorf("outbound config: %w", err)
	}
	return a.applyMasterOutbound(nodeID, tp, mob)
}

// Запись и контрольное чтение используют один набор параметров.
func (a *API) applyMasterOutbound(nodeID string, tp tunnel.Params, mob map[string]any) error {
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
		if err := a.verifyMTU(written, "outbounds", nodeID, tp); err != nil {
			return fmt.Errorf("проверка исходящего подключения на основном сервере: %w", err)
		}
	}
	a.Store.AddEvent("node_transport", "ok", fmt.Sprintf("на основном сервере обновлено исходящее подключение %s (%s)", nodeID, tp.Transport), "{}")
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
		return fmt.Errorf("невозможно сохранить исходящее подключение на основном сервере")
	}
	return a.RewriteMasterOutbound(nodeID, mob)
}

func (a *API) userProto(proto string) bool {
	if a.UserProto == nil {
		return false
	}
	return a.UserProto(proto)
}
