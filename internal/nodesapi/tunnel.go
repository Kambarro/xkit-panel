package nodesapi

// tunnel.go — структурированный редактор каскадного туннеля ноды (шаг 2.7):
// правки полей (порт/SNI/path/service_name, regen REALITY-ключей) применяются на
// ОБА конца атомарно. Всё, что относится к xray/мастеру/survey, — через Deps.

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
)

func (a *API) paramsFromCfg(tr, host string, port int, cfg string) tunnel.Params {
	if a.ParamsFromCfg == nil {
		return tunnel.Params{Transport: tunnel.Transport(tr), Host: host, Port: port}
	}
	return a.ParamsFromCfg(tr, host, port, cfg)
}

func (a *API) applyBothEnds(nodeID, host string, tp tunnel.Params) error {
	if a.ApplyBothEnds == nil {
		return fmt.Errorf("применение туннеля недоступно")
	}
	return a.ApplyBothEnds(nodeID, host, tp)
}

func (a *API) surveyRunning(id string) bool {
	if a.SurveyRunning == nil {
		return false
	}
	return a.SurveyRunning(id)
}

func (a *API) genKeys() (string, string, error) {
	if a.GenKeys == nil {
		return "", "", fmt.Errorf("генератор REALITY-ключей недоступен")
	}
	return a.GenKeys()
}

func (a *API) validTunnelField(v string) bool {
	if a.ValidTunnelField == nil {
		return false
	}
	return a.ValidTunnelField(v)
}

func (a *API) syncFirewall() {
	if a.SyncFirewall != nil {
		a.SyncFirewall()
	}
}

// GET /api/nodes/tunnel?id — текущие параметры туннеля для формы.
func (a *API) Tunnel(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host, tr, tunnelCfg string
	var port int
	if err := a.Store.DB().QueryRow(`SELECT host,port,tunnel,tunnel_cfg FROM nodes WHERE id=?`, id).Scan(&host, &port, &tr, &tunnelCfg); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	var tc map[string]any
	httpx.UnmarshalLogged([]byte(tunnelCfg), &tc)
	str := func(k string) string { v, _ := tc[k].(string); return v }
	sni := str("sni")
	if sni == "" {
		sni = host
	}
	// нормализуем legacy-алиасы для UI-флагов
	switch tr {
	case "reality", "tcp":
		tr = "tcp-reality"
	case "xhttp":
		tr = "xhttp-reality"
	case "ws":
		tr = "ws-tls"
	case "grpc":
		tr = "grpc-tls"
	case "hy2":
		tr = "hysteria2"
	}
	httpx.WriteJSON(w, map[string]any{
		"id": id, "host": host, "transport": tr, "port": port,
		"sni": sni, "path": str("path"), "service_name": str("serviceName"),
		"public_key": str("publicKey"), "short_id": str("shortId"),
		"mtu": a.Store.NodeMTU(id), "uuid": str("uuid"),
		"is_reality": tr == "tcp-reality" || tr == "xhttp-reality",
		"is_tls":     tr == "ws-tls" || tr == "grpc-tls" || tr == "hysteria2",
		"is_ws":      tr == "ws-tls" || tr == "xhttp-reality", "is_grpc": tr == "grpc-tls",
	})
}

// POST /api/nodes/tunnel/update {id, port, sni, path, service_name, regen_keys} —
// редактировать поля туннеля. Применяет на ОБА конца атомарно, откат при провале.
// Транспорт НЕ меняется здесь (для этого /api/nodes/transport). Ключи REALITY — regen опц.
func (a *API) UpdateTunnel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID          string `json:"id"`
		Port        int    `json:"port"`
		SNI         string `json:"sni"`
		Path        string `json:"path"`
		ServiceName string `json:"service_name"`
		RegenKeys   bool   `json:"regen_keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	unlock, err := a.LockNodeChange(body.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer unlock()
	var host, tr, tunnelCfg string
	var port int
	if err := a.Store.DB().QueryRow(`SELECT host,port,tunnel,tunnel_cfg FROM nodes WHERE id=?`, body.ID).Scan(&host, &port, &tr, &tunnelCfg); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if tr == "" || tr == "awg" {
		http.Error(w, "нода не на xray-каскаде (AWG — отдельный механизм)", 400)
		return
	}
	if err := a.CheckTransportChange(body.ID); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	tp := a.paramsFromCfg(tr, host, port, tunnelCfg)
	// применим правки полей
	if body.Port != 0 {
		if body.Port < 1 || body.Port > 65535 {
			http.Error(w, "port 1..65535", 400)
			return
		}
		tp.Port = body.Port
	}
	// SEC-04: SNI/path/serviceName попадают в конфиг и shell на ноде —
	// только безопасные символы (анти-инъекция через heredoc/кавычки).
	if body.SNI != "" {
		if !a.validTunnelField(body.SNI) {
			http.Error(w, "sni: допустимы A-Za-z0-9._:/-", 400)
			return
		}
		tp.SNI = body.SNI
	}
	if body.Path != "" {
		if !a.validTunnelField(body.Path) {
			http.Error(w, "path: допустимы A-Za-z0-9._:/-", 400)
			return
		}
		tp.Path = body.Path
	}
	if body.ServiceName != "" {
		if !a.validTunnelField(body.ServiceName) {
			http.Error(w, "service_name: допустимы A-Za-z0-9._:/-", 400)
			return
		}
		tp.ServiceName = body.ServiceName
	}
	// REALITY: regen ключей опционально
	if body.RegenKeys && (tp.Transport == tunnel.TCPReality || tp.Transport == tunnel.XHTTPReality) {
		priv, pub, err := a.genKeys()
		if err != nil {
			http.Error(w, "reality keys: "+err.Error(), 500)
			return
		}
		tp.PrivateKey, tp.PublicKey, tp.ShortID = priv, pub, util.RandomHex(4)
	}
	if err := a.protectWebPorts(body.ID, host, port, tp.Port, tp.Transport); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	tp.MTU = a.Store.NodeMTU(body.ID)
	if tp.Transport == tunnel.WSTLS || tp.Transport == tunnel.GRPCTLS || tp.Transport == tunnel.Hysteria2 {
		tp.TLSCert = "/etc/letsencrypt/live/" + tp.SNI + "/fullchain.pem"
		tp.TLSKey = "/etc/letsencrypt/live/" + tp.SNI + "/privkey.pem"
		if err := EnsureTLSCert(tp.SNI, func(remote string) (string, error) { return a.SSH(host, remote) }); err != nil {
			a.Store.AddEvent("node_tls", "error", err.Error(), fmt.Sprintf(`{"node":%q}`, body.ID))
			http.Error(w, err.Error(), 500)
			return
		}
	}
	if err := a.EnsureTunnelAccess(body.ID, host, tp.Port, tp.Transport); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	// атомарно на оба конца + откат
	if err := a.applyBothEnds(body.ID, host, tp); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// сохраним обновлённый tunnel_cfg + порт в БД
	newTC := map[string]any{"publicKey": tp.PublicKey, "privateKey": tp.PrivateKey, "shortId": tp.ShortID,
		"sni": tp.SNI, "uuid": tp.UUID, "transport": string(tp.Transport), "path": tp.Path, "serviceName": tp.ServiceName}
	recordSite(newTC, tp)
	if tp.SiteName == "" {
		var prev struct{ SiteManaged bool }
		if json.Unmarshal([]byte(tunnelCfg), &prev) == nil && prev.SiteManaged {
			newTC["siteManaged"] = true
		}
	}
	if tp.Transport == tunnel.Hysteria2 {
		newTC["hy2Pass"] = tp.Hy2Pass
		newTC["hy2Obfs"] = tp.Hy2Obfs
	}
	tcBytes := httpx.MarshalLogged(newTC)
	// туннель применён на оба конца — БД обязана отражать новый cfg/порт, иначе
	// панель покажет устаревший туннель при следующем редактировании.
	if err := a.exec(`UPDATE nodes SET port=?, tunnel_cfg=?, health='alive' WHERE id=?`, tp.Port, string(tcBytes), body.ID); err != nil {
		http.Error(w, "save tunnel_cfg: "+err.Error(), 500)
		return
	}

	a.syncFirewall()
	a.Store.AddEvent("node_tunnel", "ok", fmt.Sprintf("нода %s: туннель отредактирован (порт %d)", body.ID, tp.Port), fmt.Sprintf(`{"node":%q}`, body.ID))
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": body.ID, "port": tp.Port})
}
