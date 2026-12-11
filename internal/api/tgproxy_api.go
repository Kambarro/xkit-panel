// tgproxy_api.go — Telegram Web Proxy через telemt (Rust).
// ОДИН процесс: WEB mode на loopback (127.0.0.1:18080), TLS терминирует nginx.
// Carrier websocket-lanes — лучший анти-DPI. Decoy = camo-сайт (http_upstream).
// SOCKS5 каскад через ноду (IP мастера не палится). MTProto убран — детектится.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/tgproxy"
)

func (s *Server) SetContext(ctx context.Context) { s.ctx = ctx }

func (s *Server) tgNodes() []tgproxy.Node {
	rows, err := s.store.DB().Query(`SELECT id,host FROM nodes WHERE enabled=1 AND health='alive' ORDER BY quality_score DESC, priority ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []tgproxy.Node
	for rows.Next() {
		var n tgproxy.Node
		rows.Scan(&n.ID, &n.Host)
		out = append(out, n)
	}
	return out
}

// InitTGProxy — запуск telemt при старте панели.
func (s *Server) InitTGProxy() {
	s.tgTunnel = tgproxy.NewTunnel("/var/lib/xkit-panel/node_key", s.tgNodes)
	s.tgMgr = &tgproxy.Manager{}
	s.tgTunnel.OnSwitch(func(socks, node string) {
		if err := s.tgMgr.RestartWithSocks(socks); err != nil {
			s.store.AddEvent("tgproxy", "error", "Web Proxy: не стартует после переключения каскада: "+err.Error(), "{}")
			return
		}
		s.store.AddEvent("tgproxy", "info", "Web Proxy: каскад переключён на ноду "+node, "{}")
	})
	s.tgTunnel.Start(s.ctx)
	webE := s.store.GetSetting("tg_web_enabled", "0") == "1"
	if webE {
		webS := s.store.GetSetting("tg_web_secret", "")
		slug := s.store.GetSetting("tg_web_slug", "")
		adTag := s.store.GetSetting("tg_web_ad_tag", "")
		carrier := s.store.GetSetting("tg_web_carrier", "websocket-lanes")
		if err := s.tgMgr.Apply(s.domain, webE, webS, slug, adTag, carrier, s.tgTunnel.SocksAddr()); err != nil {
			if err == tgproxy.ErrNoSocksCascade {
				s.store.AddEvent("tgproxy", "info", "Web Proxy: ждёт подъёма SOCKS-каскада", "{}")
			} else {
				s.store.AddEvent("tgproxy", "error", "Web Proxy: "+err.Error(), "{}")
			}
		} else {
			slugVal := s.store.GetSetting("tg_web_slug", "")
			if slugVal != "" {
				s.syncTGWebNginx(slugVal)
			}
		}
	}
}

// GET /api/tgproxy — статус.
func (s *Server) tgproxyStatus(w http.ResponseWriter, r *http.Request) {
	run, webE, webS, slug, carrier := s.tgMgr.Status()
	ver := tgproxyVersion()
	latest, _ := tgproxyLatestVersion()
	adTag := s.store.GetSetting("tg_web_ad_tag", "")
	httpx.WriteJSON(w, map[string]any{
		"running": run,
		"web": map[string]any{
			"enabled": webE,
			"running": run && webE,
			"slug":    slug,
			"carrier": carrier,
			"link":    tgproxy.WebLink(s.domain, slug, webS),
			"url":     fmt.Sprintf("https://%s/%s/", s.domain, slug),
			"ad_tag":  adTag,
		},
		"tunnel_node":      s.tgTunnel.NodeHost(),
		"tunnel_socks":     s.tgTunnel.SocksAddr(),
		"version":          ver,
		"latest":           latest,
		"update_available": latest != "" && ver != "" && ver != latest,
	})
}

// POST /api/tgproxy/web {enabled, carrier?, ad_tag?}
func (s *Server) tgproxyWeb(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool   `json:"enabled"`
		Carrier string `json:"carrier"`
		AdTag   string `json:"ad_tag"`
	}
	json.NewDecoder(r.Body).Decode(&body)

	webS := s.store.GetSetting("tg_web_secret", "")
	slug := s.store.GetSetting("tg_web_slug", "")
	if body.Enabled {
		if webS == "" {
			var err error
			webS, err = tgproxy.GenWebSecret()
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			s.store.SetSetting("tg_web_secret", webS)
		}
		if slug == "" {
			slug = tgproxy.GenSlug()
			s.store.SetSetting("tg_web_slug", slug)
		}
	}
	carrier := body.Carrier
	if carrier == "" {
		carrier = s.store.GetSetting("tg_web_carrier", "websocket-lanes")
	}
	s.store.SetSetting("tg_web_carrier", carrier)
	s.store.SetSetting("tg_web_ad_tag", body.AdTag)
	s.store.SetSetting("tg_web_enabled", map[bool]string{true: "1", false: "0"}[body.Enabled])

	if err := s.tgMgr.Apply(s.domain, body.Enabled, webS, slug, body.AdTag, carrier, s.tgTunnel.SocksAddr()); err != nil {
		if err == tgproxy.ErrNoSocksCascade {
			s.store.AddEvent("tgproxy", "warn", "Web Proxy: включён, но ждёт подъёма SOCKS-каскада", "{}")
			httpx.WriteJSON(w, map[string]any{"ok": true, "degraded": true, "slug": slug, "carrier": carrier,
				"message": "каскад ещё не поднят — прокси стартует автоматически"})
			return
		}
		if !body.Enabled {
			s.store.SetSetting("tg_web_enabled", "0")
		}
		http.Error(w, err.Error(), 500)
		return
	}
	if body.Enabled {
		s.syncTGWebNginx(slug)
	} else {
		s.store.SetSetting("tg_web_enabled", "0")
		s.removeTGWebNginx()
	}
	s.store.AddEvent("tgproxy", "ok", fmt.Sprintf("Web Proxy %v (/%s/, carrier=%s)", body.Enabled, slug, carrier), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "slug": slug, "carrier": carrier,
		"link": tgproxy.WebLink(s.domain, slug, webS), "url": fmt.Sprintf("https://%s/%s/", s.domain, slug)})
}

// POST /api/tgproxy/update — обновить telemt binary.
func (s *Server) tgproxyUpdate(w http.ResponseWriter, r *http.Request) {
	latest, err := tgproxyLatestVersion()
	if err != nil || latest == "" {
		http.Error(w, "не удалось получить последнюю версию", 500)
		return
	}
	arch := "x86_64-linux-gnu"
	if runtime.GOARCH == "arm64" {
		arch = "aarch64-linux-gnu"
	}
	assetName := fmt.Sprintf("telemt-%s.tar.gz", arch)
	checksumName := fmt.Sprintf("telemt-%s.tar.gz.sha256", arch)
	script := fmt.Sprintf(`set -e
cd /tmp
curl -fsSL -o telemt-upd.tar.gz 'https://github.com/telemt/telemt/releases/download/%s/%s'
curl -fsSL -o telemt-upd.sha256 'https://github.com/telemt/telemt/releases/download/%s/%s'
echo "$(cat telemt-upd.sha256)  telemt-upd.tar.gz" | sha256sum -c
tar xzf telemt-upd.tar.gz
install -m755 telemt /usr/local/bin/telemt
rm -f telemt-upd.tar.gz telemt-upd.sha256 telemt
/usr/local/bin/telemt --version 2>&1 | head -1`, latest, assetName, latest, checksumName)
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		http.Error(w, "обновление telemt: "+strings.TrimSpace(string(out)), 500)
		return
	}
	s.store.AddEvent("tgproxy", "ok", fmt.Sprintf("telemt обновлён → %s", strings.TrimSpace(string(out))), "{}")
	s.tgMgr.RestartWithSocks(s.tgTunnel.SocksAddr())
	httpx.WriteJSON(w, map[string]any{"ok": true, "version": strings.TrimSpace(string(out))})
}

// TGProxyLinks — tg:// ссылки для подписки клиента.
func (s *Server) TGProxyLinks() []string {
	var out []string
	run, webE, webS, slug, _ := s.tgMgr.Status()
	if !run || !webE || webS == "" {
		return out
	}
	out = append(out, tgproxy.WebLink(s.domain, slug, webS))
	return out
}

func tgproxyVersion() string {
	out, err := exec.Command("/usr/local/bin/telemt", "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func tgproxyLatestVersion() (string, error) {
	tags := githubReleases("telemt/telemt", 1)
	if len(tags) > 0 {
		return tags[0], nil
	}
	return "", fmt.Errorf("no releases")
}

func (s *Server) syncTGWebNginx(slug string) {
	if slug == "" {
		return
	}
	confPath := "/etc/nginx/conf.d/xkit-panel.conf"
	out, err := os.ReadFile(confPath)
	if err != nil {
		return
	}
	conf := string(out)
	marker := "# XKIT-TGWEB"
	loc := marker + "\n" + tgproxy.NginxLocation(slug) + "# /XKIT-TGWEB"
	if i := strings.Index(conf, marker); i >= 0 {
		if j := strings.Index(conf[i:], "# /XKIT-TGWEB"); j >= 0 {
			conf = conf[:i] + conf[i+j+len("# /XKIT-TGWEB"):]
		}
	}
	firstServer := strings.Index(conf, "server {")
	if firstServer < 0 {
		return
	}
	rest := conf[firstServer:]
	rootLoc := strings.Index(rest, "location / {")
	if rootLoc < 0 {
		return
	}
	afterRoot := rest[rootLoc:]
	closeIdx := strings.Index(afterRoot, "}")
	if closeIdx < 0 {
		return
	}
	insertAt := firstServer + rootLoc + closeIdx + 1
	conf = conf[:insertAt] + "\n" + loc + conf[insertAt:]
	exec.Command("bash", "-c", fmt.Sprintf("cat > %s << 'XEOF'\n%s\nXEOF", confPath, conf)).Run()
	exec.Command("nginx", "-t").Run()
	exec.Command("systemctl", "reload", "nginx").Run()
}

func (s *Server) removeTGWebNginx() {
	confPath := "/etc/nginx/conf.d/xkit-panel.conf"
	out, err := os.ReadFile(confPath)
	if err != nil {
		return
	}
	conf := string(out)
	marker := "# XKIT-TGWEB"
	if i := strings.Index(conf, marker); i >= 0 {
		if j := strings.Index(conf[i:], "# /XKIT-TGWEB"); j >= 0 {
			conf = conf[:i] + conf[i+j+len("# /XKIT-TGWEB"):]
			exec.Command("bash", "-c", fmt.Sprintf("cat > %s << 'XEOF'\n%s\nXEOF", confPath, conf)).Run()
			exec.Command("systemctl", "reload", "nginx").Run()
		}
	}
}

func atoiDefault(s string, def int) int {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n == 0 {
		return def
	}
	return n
}
