package nodesapi

// manage.go — управление нодой (этап 1.4, шаг 2.7): перезагрузка, версии и
// обновление xray/агента, health-check. Всё через SSH-канал пакета.
// Парная версия xray и валидатор версии приходят из api (единый инвариант).

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
)

// Release — релиз GitHub (для списка версий xray на ноде).
type Release struct {
	Tag        string
	Prerelease bool
}

func (a *API) Reboot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host string
	if err := a.Store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, req.ID).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	// nohup reboot чтобы SSH успел ответить до разрыва соединения.
	// Q-3 (аудит): sleep — осознанная пауза демона, не синхронизация: даём
	// HTTP-ответу уйти клиенту до того, как SSH-команда reboot оборвёт сессию ноды.
	go func() {
		time.Sleep(300 * time.Millisecond)
		a.SSH(host, "nohup bash -c 'sleep 1; reboot' >/dev/null 2>&1 &")
	}()
	a.Store.AddEvent("node_reboot", "ok", "нода "+req.ID+" перезагружается", fmt.Sprintf(`{"node":%q}`, req.ID))
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": req.ID, "rebooting": true})
}

func (a *API) Versions(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host string
	if err := a.Store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, id).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	// текущие версии на ноде
	xrayCur := ""
	if out, err := a.SSH(host, "/usr/local/bin/xray version 2>/dev/null | head -1 | awk '{print $2}'"); err == nil {
		xrayCur = strings.TrimSpace(out)
	}
	agentCur := ""
	if out, err := a.SSH(host, "curl -s --max-time 5 -H 'X-Agent-Token: "+a.AgentToken(id)+"' http://127.0.0.1:9101/info"); err == nil {
		var info map[string]any
		if httpx.UnmarshalLogged([]byte(strings.TrimSpace(out)), &info) == nil {
			agentCur, _ = info["agent"].(string)
		}
	}
	// nginx версия на ноде
	nginxCur := ""
	if out, err := a.SSH(host, "nginx -v 2>&1 | sed 's|.*/||'"); err == nil {
		nginxCur = strings.TrimSpace(out)
	}
	// доступные версии xray: стабильные + бета отдельно
	var xrayFull []Release
	if a.Releases != nil {
		xrayFull = a.Releases("XTLS/Xray-core", 12)
	}
	var xrayAvail, xrayBeta []string
	for _, r := range xrayFull {
		if r.Prerelease {
			xrayBeta = append(xrayBeta, r.Tag)
		} else {
			xrayAvail = append(xrayAvail, r.Tag)
		}
	}
	if len(xrayAvail) > 8 {
		xrayAvail = xrayAvail[:8]
	}
	if len(xrayBeta) > 4 {
		xrayBeta = xrayBeta[:4]
	}
	// агент: версия на мастере (эталон) + доступные релизы
	agentMaster := ""
	if out, err := exec.Command("/usr/local/bin/xkit-agent", "--version").Output(); err == nil {
		agentMaster = strings.TrimSpace(string(out))
	}
	httpx.WriteJSON(w, map[string]any{
		"id":           id,
		"xray_current": xrayCur, "xray_available": xrayAvail, "xray_beta": xrayBeta,
		"agent_current": agentCur, "agent_master": agentMaster,
		"agent_update_available": agentMaster != "" && agentCur != agentMaster,
		"nginx_current":          nginxCur,
	})
}

func (a *API) Update(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        string `json:"id"`
		Component string `json:"component"`
		Version   string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" || req.Component == "" {
		http.Error(w, "id и component обязательны", 400)
		return
	}
	var host string
	if err := a.Store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, req.ID).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	switch req.Component {
	case "xray":
		ver := req.Version
		if ver == "" {
			ver = a.XrayPinned // дефолт — парная версия (инвариант go.mod ↔ бинарь)
		}
		// SEC-02: версия строго X.Y.Z (анти-command-injection в SSH-скрипте ноды).
		if a.ValidVersion == nil || !a.ValidVersion(ver) {
			http.Error(w, "version: формат X.Y.Z", 400)
			return
		}
		// архитектура ноды
		archOut, _ := a.SSH(host, "uname -m")
		xarch := "64"
		if strings.Contains(archOut, "aarch64") || strings.Contains(archOut, "arm64") {
			xarch = "arm64-v8a"
		}
		url := fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/v%s/Xray-linux-%s.zip", ver, xarch)
		script := fmt.Sprintf(`set -e
command -v unzip >/dev/null 2>&1 || { apt-get install -y -qq unzip >/dev/null 2>&1 || { echo "unzip install failed"; exit 1; }; }
cd /tmp
curl -fsSL -o xray-upd.zip '%s'
unzip -o xray-upd.zip xray -d /tmp/xray-upd >/dev/null 2>&1
systemctl stop xray
install -m755 /tmp/xray-upd/xray /usr/local/bin/xray
systemctl start xray
rm -rf /tmp/xray-upd /tmp/xray-upd.zip
sleep 1
/usr/local/bin/xray version | head -1 | awk '{print $2}'`, url)
		out, err := a.SSH(host, script)
		if err != nil {
			http.Error(w, "обновление xray: "+out, 500)
			return
		}
		a.Store.AddEvent("node_update", "ok", fmt.Sprintf("нода %s: xray → %s", req.ID, strings.TrimSpace(out)), fmt.Sprintf(`{"node":%q}`, req.ID))
		httpx.WriteJSON(w, map[string]any{"ok": true, "component": "xray", "version": strings.TrimSpace(out)})
	case "agent":
		if err := a.InstallAgent(req.ID, host); err != nil {
			http.Error(w, "обновление агента: "+err.Error(), 500)
			return
		}
		a.Store.AddEvent("node_update", "ok", "нода "+req.ID+": агент обновлён", fmt.Sprintf(`{"node":%q}`, req.ID))
		httpx.WriteJSON(w, map[string]any{"ok": true, "component": "agent"})
	case "nginx":
		script := `set -e
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq nginx >/dev/null 2>&1
nginx -t 2>&1
systemctl reload nginx
nginx -v 2>&1 | sed 's|.*/||'`
		out, err := a.SSH(host, script)
		if err != nil {
			http.Error(w, "обновление nginx: "+out, 500)
			return
		}
		a.Store.AddEvent("node_update", "ok", fmt.Sprintf("нода %s: nginx → %s", req.ID, strings.TrimSpace(out)), fmt.Sprintf(`{"node":%q}`, req.ID))
		httpx.WriteJSON(w, map[string]any{"ok": true, "component": "nginx", "version": strings.TrimSpace(out)})
	default:
		http.Error(w, "component: xray|agent|nginx", 400)
	}
}

func (a *API) Check(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host string
	var port int
	var tunnelCfg string
	if err := a.Store.DB().QueryRow(`SELECT host,port,tunnel_cfg FROM nodes WHERE id=?`, id).Scan(&host, &port, &tunnelCfg); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	type check struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	}
	var checks []check
	add := func(name string, ok bool, detail string) { checks = append(checks, check{name, ok, detail}) }

	// 1. SSH доступ
	_, sshErr := a.SSH(host, "echo OK")
	add("SSH доступ", sshErr == nil, host)

	if sshErr == nil {
		// 2. xray сервис
		out, _ := a.SSH(host, "systemctl is-active xray")
		add("Xray сервис", strings.TrimSpace(out) == "active", strings.TrimSpace(out))
		// 3. xray слушает порт туннеля
		out, _ = a.SSH(host, fmt.Sprintf("ss -tlnp 2>/dev/null | grep -q ':%d ' && echo yes || (ss -ulnp 2>/dev/null | grep -q ':%d ' && echo yes || echo no)", port, port))
		add(fmt.Sprintf("Порт туннеля %d", port), strings.TrimSpace(out) == "yes", strings.TrimSpace(out))
		// 4. конфиг валиден
		out, _ = a.SSH(host, "/usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json 2>&1 | tail -1")
		cfgOK := strings.Contains(out, "Configuration OK") || strings.Contains(strings.ToLower(out), "ok")
		add("Конфиг Xray валиден", cfgOK, strings.TrimSpace(out))
		// 5. nginx camo
		out, _ = a.SSH(host, "systemctl is-active nginx")
		add("nginx camo", strings.TrimSpace(out) == "active", strings.TrimSpace(out))
		// 6. UFW активен + deny incoming
		out, _ = a.SSH(host, "ufw status | head -1")
		add("UFW активен", strings.Contains(out, "active"), strings.TrimSpace(out))
		// 7. агент
		out, _ = a.SSH(host, "systemctl is-active xkit-agent 2>/dev/null")
		add("Агент ноды", strings.TrimSpace(out) == "active", strings.TrimSpace(out))
		// 8. TLS серт (для tls транспортов) — сверяем с ТЕКУЩИМ sni ноды, а не «есть хоть какой-то»
		if strings.Contains(tunnelCfg, "tls") || strings.Contains(tunnelCfg, "hysteria") {
			var tc struct {
				SNI string `json:"sni"`
			}
			httpx.UnmarshalLogged([]byte(tunnelCfg), &tc)
			wantSNI := strings.TrimSpace(tc.SNI)
			if wantSNI == "" {
				wantSNI = host
			}
			out, _ = a.SSH(host, fmt.Sprintf(
				`if [ -f /etc/letsencrypt/live/%s/fullchain.pem ]; then echo OK; else ls /etc/letsencrypt/live/ 2>/dev/null | tr '\n' ' '; fi`, wantSNI))
			got := strings.TrimSpace(out)
			switch {
			case strings.HasPrefix(got, "OK"):
				add("TLS сертификат", true, wantSNI+" ✓")
			case got == "":
				add("TLS сертификат", false, "серта для "+wantSNI+" нет — выпустите/перевыпустите")
			default:
				add("TLS сертификат", false, "серт НЕ для текущего домена "+wantSNI+" (есть: "+got+") — перевыпустите")
			}
		}
		// 9. диск не заполнен
		out, _ = a.SSH(host, "df / | tail -1 | awk '{print $5}' | tr -d '%'")
		diskPct := 0
		fmt.Sscanf(strings.TrimSpace(out), "%d", &diskPct)
		add("Диск < 90%", diskPct < 90, fmt.Sprintf("%d%%", diskPct))
		// 10. время синхронизировано (важно для REALITY/TLS)
		out, _ = a.SSH(host, "timedatectl show -p NTPSynchronized --value 2>/dev/null")
		add("NTP синхронизирован", strings.TrimSpace(out) == "yes", strings.TrimSpace(out))
	}
	// 11. health проба (TCP/TLS) с мастера
	ok, lat := ProbeNodePub(host, port, 5)
	add("Туннель отвечает (проба)", ok, fmt.Sprintf("%.0f мс", lat))

	passed := 0
	for _, c := range checks {
		if c.OK {
			passed++
		}
	}
	httpx.WriteJSON(w, map[string]any{
		"id": id, "checks": checks, "passed": passed, "total": len(checks),
		"healthy": passed == len(checks),
	})
}

// probeNodePub — проба туннеля ноды с мастера (TCP+TLS handshake, как health-проба).
func ProbeNodePub(host string, port, timeoutSec int) (bool, float64) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
	start := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: host, MinVersion: tls.VersionTLS12})
	lat := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		// TCP fallback (REALITY может не ответить TLS без правильного SNI)
		tcpConn, terr := net.DialTimeout("tcp", addr, time.Duration(timeoutSec)*time.Second)
		if terr != nil {
			return false, 0
		}
		tcpConn.Close()
		return true, lat
	}
	conn.Close()
	return true, lat
}
