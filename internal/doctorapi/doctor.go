// Package doctorapi — самодиагностика панели и отчёт для комьюнити
// (этап 1.4, шаг 2.6). Логика перенесена из internal/api; все обращения к
// другим доменам (firewall, reality, hysteria2, бэкапы, SSH нод, BBR) идут
// через инъекцию — пакет ничего не знает про *api.Server.
package doctorapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики домена диагностики.
type API struct {
	Store        *store.Store
	Version      string
	Domain       func() string
	AgentPort    int
	UFWChecks    func() []Check
	SyncFirewall http.HandlerFunc
	FixFail2ban  func(r *http.Request) error
	FixReality   func(r *http.Request) error
	FixHysteria2 func(tag string) error
	Hy2Smoke     func() []Check
	BackupMgr    func() *backup.Manager
	AgentToken   func(nodeID string) string
	SSH          func(host, script string) (string, error)
	SSHNode      func(n store.Node, script string) (string, error)
	InstallAgent func(store.Node) error
	NodeCommand  func(context.Context, store.Node, string) (string, error)
	NodePaths    func(id, host string) (status, detail string)
	Congestion   func() (string, error)
	RestoreXray  func(context.Context) error
	RealityReady func(context.Context) bool

	MasterSecurity    func() (securityapi.Fail2banState, []Check)
	CheckMasterCamo   func(string) (status, detail string)
	CheckRenewal      func(context.Context, string) Check
	CheckNodeSecurity func(context.Context, string) (securityapi.NodeSecurity, error)
	CheckNodeCamo     func(context.Context, string) (status, detail string)
	RepairNodeCamo    func(context.Context, string) error
	CanRepairNodeCamo func(*http.Request) bool
}

// Deps — зависимости домена (те же поля, что у API; отдельный тип для читаемости).
type Deps = API

// New — конструктор.
func New(d Deps) *API { a := d; return &a }

func (a *API) domain() string {
	if a.Domain == nil {
		return ""
	}
	return a.Domain()
}

func (a *API) fixReality(r *http.Request) error {
	if a.FixReality == nil {
		return fmt.Errorf("fixReality недоступен")
	}
	return a.FixReality(r)
}

func (a *API) fixHysteria2(tag string) error {
	if a.FixHysteria2 == nil {
		return fmt.Errorf("fixHysteria2 недоступен")
	}
	return a.FixHysteria2(tag)
}

func (a *API) hy2Smoke() []Check {
	if a.Hy2Smoke == nil {
		return nil
	}
	return a.Hy2Smoke()
}

func (a *API) backupMgr() *backup.Manager {
	if a.BackupMgr == nil {
		return nil
	}
	return a.BackupMgr()
}

func (a *API) agentToken(id string) string {
	if a.AgentToken == nil {
		return ""
	}
	return a.AgentToken(id)
}

func (a *API) congestion() (string, error) {
	if a.Congestion == nil {
		return "", fmt.Errorf("недоступно")
	}
	return a.Congestion()
}

type Check struct {
	// Never send the local evidence to clients or include it in shared reports.
	Stamp       string `json:"-"`
	TLSTemplate bool   `json:"tls_template,omitempty"`
	TLSMethod   bool   `json:"tls_method,omitempty"`
	TLSHook     bool   `json:"tls_hook,omitempty"`
	TLSWebroot  bool   `json:"tls_webroot,omitempty"`
	TLSTimer    bool   `json:"tls_timer,omitempty"`
	Domain      string `json:"domain,omitempty"` // set only on the owner's TLS offer
	Key         string `json:"key,omitempty"`
	NodeHost    string `json:"-"`
	NodePort    int    `json:"-"`

	NodeID string `json:"node_id,omitempty"`
	Code   string `json:"code,omitempty"` // assigned by the panel, not by a remote action

	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Status     string      `json:"status"` // ok, warn, error, checking
	Detail     string      `json:"detail"`
	Fixable    bool        `json:"fixable"`
	Repairable bool        `json:"repairable,omitempty"` // отдельное подтверждение, не установка через /fix
	FixLabel   string      `json:"fix_label,omitempty"`
	RepairHint *RepairHint `json:"repair_hint,omitempty"`
}

func fail2banCheck(stores ...*store.Store) Check {
	var st *store.Store
	if len(stores) > 0 {
		st = stores[0]
	}
	return masterSecurityCheck(securityapi.MasterFail2ban(context.Background(), st))
}

func masterSecurityCheck(state securityapi.Fail2banState) Check {
	c := Check{ID: "f2b", Name: "Fail2ban", Status: "warn", Detail: state.Detail}
	if state.Protected {
		c.Status = "ok"
	} else if !state.ServiceActive && state.RepairBlock == "" {
		c.Fixable, c.FixLabel = true, "Установить/запустить"
	} else if state.ServiceActive && state.Repairable {
		c.Fixable, c.Repairable, c.FixLabel = true, true, "Исправить защиту SSH"
	} else {
		c.RepairHint = repairHint(masterHints, state.RepairBlock)
	}
	return c
}

const (
	agentCurlError = "XKIT_DOCTOR_CURL_ERROR"
	agentHTTPError = "XKIT_DOCTOR_HTTP_ERROR"
)

// Сбой локального запроса не должен менять код завершения SSH или отдавать частичный ответ.
func agentDoctorScript(token string, port int) string {
	if strings.ContainsAny(token, "\r\n\x00") {
		token = ""
	}
	return fmt.Sprintf(`if reply=$(curl -q -s --noproxy '*' --max-time 8 -w ':%%{http_code}' -H @- http://127.0.0.1:%d/doctor 2>/dev/null <<'HEADER'
X-Agent-Token: %s
HEADER
); then
  case "$reply" in
    *:200) printf '%%s\n' "${reply%%:200}" ;;
    *) echo %s ;;
  esac
else
  echo %s
fi`, port, token, agentHTTPError, agentCurlError)
}

func parseAgentChecks(out, token string) []Check {
	var checks []Check
	if json.Unmarshal([]byte(out), &checks) != nil || len(checks) == 0 {
		return nil
	}
	seen := map[string]bool{"ssh": true, "agent": true, "paths": true}
	for _, c := range checks {
		if strings.TrimSpace(c.ID) == "" || seen[c.ID] {
			return nil
		}
		switch c.Status {
		case "ok", "warn", "error", "checking":
		default:
			return nil
		}
		seen[c.ID] = true
		for _, field := range []string{c.ID, c.Name, c.Detail} {
			if (token != "" && strings.Contains(field, token)) || strings.Contains(field, "X-Agent-Token") || strings.Contains(field, "curl ") {
				return nil
			}
		}
	}
	return checks
}

func (a *API) Checks() []Check {
	var checks []Check
	add := func(id, name, status, detail string, fixable bool, fixLabel string) {
		checks = append(checks, Check{ID: id, Name: name, Status: status, Detail: detail, Fixable: fixable, FixLabel: fixLabel})
	}

	checks = append(checks, a.tlsChecks(context.Background(), a.domain())...)

	// 2. Camo alive
	if a.CheckMasterCamo != nil {
		status, detail := a.CheckMasterCamo(a.domain())
		// A TLS error is not permission to overwrite the owner's site.
		add("camo", "Camo-сайт", status, detail, false, "")
	}

	checks = append(checks, serviceCheck("xray", "Xray-core"))
	// 4. Xray version
	if out, err := exec.Command("/usr/local/bin/xray", "version").Output(); err == nil {
		ver := strings.Fields(string(out))
		if len(ver) > 1 {
			add("xray_ver", "Версия Xray", "ok", ver[1], false, "")
		}
	} else {
		add("xray_ver", "Версия Xray", "warn", "Не удалось определить", false, "")
	}

	// 5. REALITY anchor
	if ib, err := a.Store.GetInbound("vless-reality"); err != nil {
		add("reality", "REALITY", "unknown", "Не удалось прочитать настройки", false, "")
	} else if ib != nil && ib.Enabled {
		add("reality", "REALITY якорь :443", "ok", "Включён в настройках", false, "")
		if a.RealityReady != nil && !a.RealityReady(context.Background()) {
			add("reality_access", "Доступ REALITY", "error", "Доступ клиентов не подтверждён", true, "Восстановить")
		}
	} else {
		add("reality", "REALITY якорь :443", "error", "Вход или доступ клиентов не подтверждён", true, "Восстановить")
	}

	// 5b. Hysteria2: РЕАЛЬНАЯ auth-проба (аудит #2c) — порт может слушать,
	// но inbound без users отвечает 404 на любой auth.
	checks = append(checks, a.hy2Smoke()...)

	// 6. Subscription alive — РЕАЛЬНАЯ проверка выдачи, не корня.
	// УРОК (владелец): запрос "/<prefix>/" без subId всегда отдаёт 404, поэтому
	// старая проверка была фиктивной. Берём sub_id реального клиента и проверяем
	// 200 + непустое тело; при отсутствии клиентов честно говорим, что проверить
	// нечего.
	subPrefix, prefixErr := a.Store.GetSettingChecked("sub_prefix", "")
	var subID string
	clientErr := a.Store.DB().QueryRow(`SELECT sub_id FROM clients WHERE enabled=1 AND sub_id<>'' ORDER BY created_at LIMIT 1`).Scan(&subID)
	switch {
	case prefixErr != nil || clientErr != nil && !errors.Is(clientErr, sql.ErrNoRows):
		add("sub", "Подписки", "unknown", "Не удалось прочитать настройки или список клиентов", false, "")
	case errors.Is(clientErr, sql.ErrNoRows):
		add("sub", "Подписки", "info", "Нет активных клиентов с подпиской — выдача не проверялась", false, "")
	case subPrefix == "":
		add("sub", "Подписки", "warn", "Префикс не задан", false, "")
	default:
		testURL := "https://" + a.domain() + "/" + subPrefix + "/" + subID
		if out, err := exec.Command("curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{size_download}", "--max-time", "5", testURL).Output(); err == nil {
			parts := strings.Fields(strings.TrimSpace(string(out)))
			code, size := "", "0"
			if len(parts) > 0 {
				code = parts[0]
			}
			if len(parts) > 1 {
				size = parts[1]
			}
			if code == "200" && size != "0" {
				add("sub", "Подписки", "ok", "Выдача подписки OK ("+size+" байт)", false, "")
			} else {
				add("sub", "Подписки", "warn", "HTTP "+code+" · "+size+" байт", false, "")
			}
		} else {
			add("sub", "Подписки", "error", "Не отвечает", false, "")
		}
	}

	// 7. BBR
	if congestion, err := a.congestion(); err != nil || congestion == "" {
		add("bbr", "BBR", "unknown", "Не удалось проверить", false, "")
	} else if congestion == "bbr" {
		add("bbr", "BBR", "ok", "Включён", false, "")
	} else {
		add("bbr", "BBR", "info", "Не используется", false, "")
	}

	// 8. UFW
	if a.UFWChecks != nil {
		checks = append(checks, a.UFWChecks()...)
	} else {
		add("ufw", "Firewall (UFW)", "warn", "Проверка недоступна", false, "")
	}

	if a.MasterSecurity != nil {
		state, ssh := a.MasterSecurity()
		checks = append(checks, masterSecurityCheck(state))
		checks = append(checks, ssh...)
	} else {
		checks = append(checks, fail2banCheck(a.Store))
	}

	// 10. Disk space
	if out, err := exec.Command("df", "--output=avail", "-B1", "/").Output(); err == nil {
		lines := strings.Fields(string(out))
		if len(lines) > 1 {
			var avail int64
			fmt.Sscanf(lines[1], "%d", &avail)
			gb := avail / (1024 * 1024 * 1024)
			if gb > 2 {
				add("disk", "Диск", "ok", fmt.Sprintf("%d GB свободно", gb), false, "")
			} else if gb > 0 {
				add("disk", "Диск", "warn", fmt.Sprintf("Мало: %d GB", gb), false, "")
			} else {
				add("disk", "Диск", "error", "Нет места!", false, "")
			}
		}
	}

	if checks[len(checks)-1].ID != "disk" {
		add("disk", "Диск", "unknown", "Не удалось определить свободное место", false, "")
	}
	geo := Check{ID: "geo", Name: "GeoIP/GeoSite", Status: "ok", Detail: "Файлы на месте"}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		fi, err := os.Lstat("/usr/local/share/xray/" + name)
		if os.IsNotExist(err) {
			geo.Status, geo.Detail, geo.Fixable, geo.FixLabel = "warn", name+" отсутствует", true, "Скачать"
			continue
		}
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			geo.Status, geo.Detail, geo.Fixable, geo.FixLabel = "unknown", "Проверьте файл "+name, false, ""
			break
		}
	}
	checks = append(checks, geo)
	checks = append(checks, serviceCheck("nginx", "Nginx"), a.backupCheck())

	// === Ноды (через агент /doctor) ===
	if nodes, e := a.Store.AllNodes(); e == nil {
		ssh := a.SSHNode
		if ssh == nil && a.SSH != nil {
			ssh = func(n store.Node, script string) (string, error) { return a.SSH(n.Host, script) }
		}
		for _, n := range nodes {
			if !n.Enabled || ssh == nil {
				continue
			}
			prefix := "node_" + n.Name + "_"
			nodeCheck := func(code, name, status, detail string) {
				c := Check{ID: prefix + code, NodeID: n.ID, NodeHost: n.Host, NodePort: n.SSHPort, Code: code, Name: n.Name + ": " + name, Status: status, Detail: detail}
				if code == "xray" {
					c.Name = n.Name + ": Xray"
					if status == "error" {
						c.Fixable, c.FixLabel = true, "Запустить Xray"
					}
				}
				if code == "agent" && (status == "error" || status == "warn") {
					c.Fixable, c.FixLabel = true, "Установить агент заново"
				}
				checks = append(checks, c)
			}
			token := a.agentToken(n.ID)
			out, err := ssh(n, agentDoctorScript(token, a.AgentPort))
			if err != nil {
				nodeCheck("ssh", "SSH", "error", "Доступ не подтверждён")
				continue
			}
			nodeCheck("ssh", "SSH", "ok", "Доступен")
			out = strings.TrimSpace(out)
			if out == agentCurlError {
				nodeCheck("agent", "агент", "error", "Не отвечает")
				continue
			}
			if a.NodePaths != nil {
				status, detail := a.NodePaths(n.ID, n.Host)
				nodeCheck("paths", "мастер → нода", status, detail)
			}
			if out == agentHTTPError {
				nodeCheck("agent", "агент", "error", "Ошибка HTTP")
				continue
			}
			nodeChecks := parseAgentChecks(out, token)
			if nodeChecks == nil {
				nodeCheck("agent", "агент", "warn", "Не удалось разобрать ответ")
				continue
			}
			nodeCheck("agent", "агент", "ok", "Отвечает")
			for _, nc := range nodeChecks {
				// Старый агент подтверждал только активность UFW, а не доступ к портам.
				if nc.ID == "ufw" || nc.ID == "f2b" || nc.ID == "fail2ban" {
					continue
				}
				// Старый агент не отличает другой алгоритм от ошибки sysctl.
				if nc.ID == "bbr" && nc.Status == "warn" && nc.Detail == "Не включён" {
					nc.Status, nc.Detail = "info", "Использование BBR не подтверждено"
				}
				nodeCheck(nc.ID, nc.Name, nc.Status, nc.Detail)
			}
		}
		checks = append(checks, a.nodeSecurityChecks(nodes)...)
		checks = append(checks, a.nodeCamoChecks(nodes)...)
	} else {
		add("nodes", "Ноды", "unknown", "Список нод недоступен", false, "")
	}

	return checks
}

// Независимо от доступности агента, один SSH-снимок на обе проверки.
func (a *API) nodeSecurityChecks(nodes []store.Node) []Check {
	if a.CheckNodeSecurity == nil {
		return nil
	}
	var checks []Check
	for _, n := range nodes {
		if n.Enabled {
			checks = append(checks,
				Check{NodeID: n.ID, NodeHost: n.Host, NodePort: n.SSHPort, Code: "f2b", ID: "node-f2b:" + n.ID, Name: n.Name + ": Fail2ban", Status: "warn"},
				Check{NodeID: n.ID, NodeHost: n.Host, NodePort: n.SSHPort, Code: "ufw", ID: "node-ufw:" + n.ID, Name: n.Name + ": UFW", Status: "warn"})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	jobs := make(chan int, len(checks)/2)
	for i := 0; i < len(checks); i += 2 {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(4, len(checks)/2) {
		wg.Go(func() {
			for i := range jobs {
				f, u := &checks[i], &checks[i+1]
				f.Detail, u.Detail = "Время проверки истекло", "Время проверки истекло"
				u.RepairHint = repairHint(nodeHints, "ufw_check")
				probe, stop := context.WithTimeout(ctx, 8*time.Second)
				deadline, _ := probe.Deadline()
				if probe.Err() != nil || time.Until(deadline) <= 0 {
					stop()
					continue
				}
				id := strings.TrimPrefix(f.ID, "node-f2b:")
				state, err := a.CheckNodeSecurity(probe, id)
				expired := probe.Err() != nil || time.Until(deadline) <= 0
				stop()
				if expired {
					continue
				}
				if err != nil || state.Node != id {
					f.Detail, u.Detail = "Не подтверждены SSH и права доступа", "Не подтверждены SSH и права доступа"
					u.RepairHint = repairHint(nodeHints, "ufw_ssh")
					continue
				}
				f.Detail, u.Detail = state.Detail, state.UFW.Detail
				u.RepairHint = nil
				if state.Protected {
					f.Status = "ok"
				} else if state.SSHPort == f.NodePort && f.NodePort > 0 && state.RepairBlock == "" {
					f.Fixable, f.FixLabel = true, "Восстановить Fail2ban"
				} else if state.RepairBlock != "" {
					f.RepairHint = repairHint(masterHints, state.RepairBlock)
				}
				if state.UFW.OK {
					u.Status = "ok"
				} else if state.UFW.Repairable {
					u.Fixable, u.Repairable, u.FixLabel = true, true, "Ограничить UDP"
				} else {
					u.RepairHint = repairHint(nodeHints, state.UFW.RepairBlock)
				}
			}
		})
	}
	wg.Wait()
	return checks
}

const nodeCamoPrefix = "node-camo:"

func (a *API) checkNodeCamo(parent context.Context, id string) (string, string) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil || time.Until(deadline) <= 0 {
		return "warn", "Не проверено: истекло время проверки сайтов"
	}
	status, detail := a.CheckNodeCamo(ctx, id)
	if ctx.Err() != nil || time.Until(deadline) <= 0 {
		return "warn", "Не удалось проверить сайт за отведённое время"
	}
	if status != "ok" && status != "warn" && status != "error" {
		return "warn", "Неизвестный результат проверки сайта"
	}
	return status, detail
}

func (a *API) nodeCamoChecks(nodes []store.Node) []Check {
	if a.CheckNodeCamo == nil {
		return nil
	}
	var checks []Check
	for _, n := range nodes {
		if n.Enabled {
			checks = append(checks, Check{NodeID: n.ID, NodeHost: n.Host, NodePort: n.SSHPort, Code: "camo", ID: nodeCamoPrefix + n.ID, Name: n.Name + ": статический сайт"})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	jobs := make(chan *Check, len(checks))
	for i := range checks {
		jobs <- &checks[i]
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(4, len(checks)) {
		wg.Go(func() {
			for c := range jobs {
				c.Status, c.Detail = a.checkNodeCamo(ctx, strings.TrimPrefix(c.ID, nodeCamoPrefix))
				if c.Status == "error" && a.RepairNodeCamo != nil {
					c.Fixable, c.FixLabel = true, "Восстановить сайт"
				}
			}
		})
	}
	wg.Wait()
	return checks
}

func (a *API) fixNodeCamo(r *http.Request, id string, confirm bool) (int, error) {
	if a.CanRepairNodeCamo == nil || !a.CanRepairNodeCamo(r) {
		return http.StatusForbidden, fmt.Errorf("нужна сессия администратора")
	}
	if !confirm || strings.TrimSpace(id) == "" {
		return http.StatusBadRequest, fmt.Errorf("укажите ноду и подтвердите восстановление сайта")
	}
	ctx := r.Context()
	var enabled bool
	err := a.Store.DB().QueryRowContext(ctx, `SELECT enabled FROM nodes WHERE id=?`, id).Scan(&enabled)
	if err == sql.ErrNoRows || (err == nil && !enabled) {
		return http.StatusNotFound, fmt.Errorf("нода отсутствует или отключена")
	}
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("не удалось проверить состояние ноды")
	}
	if a.CheckNodeCamo == nil || a.RepairNodeCamo == nil {
		return http.StatusServiceUnavailable, fmt.Errorf("восстановление сайта недоступно")
	}
	// Снимок на дашборде может устареть: warn и ok не разрешают запись.
	if status, detail := a.checkNodeCamo(ctx, id); status != "error" {
		return http.StatusConflict, fmt.Errorf("восстановление не запущено: %s", detail)
	}
	// Предварительная и контрольная проверки не расходуют бюджет самого ремонта.
	repairCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	err = a.RepairNodeCamo(repairCtx, id)
	if repairCtx.Err() != nil {
		return http.StatusGatewayTimeout, fmt.Errorf("время восстановления сайта истекло; проверьте ноду повторно")
	}
	if err != nil {
		return http.StatusBadGateway, err
	}
	if status, detail := a.checkNodeCamo(ctx, id); status != "ok" {
		return http.StatusBadGateway, fmt.Errorf("восстановление не подтверждено: %s", detail)
	}
	return http.StatusOK, nil
}

func (a *API) Fix(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID      string `json:"id"`
		Confirm bool   `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if id, ok := strings.CutPrefix(body.ID, nodeCamoPrefix); ok {
		code, err := a.fixNodeCamo(r, id, body.Confirm)
		if err != nil {
			failure := map[string]any{"ok": false, "error": err.Error()}
			if code == http.StatusBadGateway || code == http.StatusGatewayTimeout {
				reason := "repair_unconfirmed"
				var diagnostic interface{ CamoCode() string }
				if errors.As(err, &diagnostic) {
					reason = diagnostic.CamoCode()
				} else if code == http.StatusGatewayTimeout {
					reason = "timeout"
				}
				failure["code"] = reason
				meta, _ := json.Marshal(map[string]string{"node": id, "code": reason})
				a.Store.AddEvent("node_camo", "error", fmt.Sprintf("Доктор: CAMO (%s): %s", id, err), string(meta))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			httpx.WriteJSON(w, failure)
			return
		}
		a.Store.AddEvent("node_camo", "ok", "Доктор: сайт восстановлен · "+id, "{}")
		httpx.WriteJSON(w, map[string]any{"ok": true})
		return
	}

	if body.ID == "ufw" {
		if a.SyncFirewall == nil {
			http.Error(w, "Сверка UFW недоступна", 503)
			return
		}
		a.SyncFirewall(w, r)
		return
	}
	err := a.Restore(r, body.ID)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			w.WriteHeader(403)
		} else if errors.Is(err, errUnknownCheck) {
			w.WriteHeader(400)
		}
		httpx.WriteJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	httpx.WriteJSON(w, map[string]any{"ok": true})
}

// doctorReport — формирует отчёт для комьюнити (JSON, копируется в issue).
func (a *API) Report(w http.ResponseWriter, r *http.Request) {
	report := map[string]any{
		"panel_version": a.Version,
		"domain":        a.domain(),
		"time":          time.Now().UTC().Format(time.RFC3339),
	}
	if out, e := exec.Command("/usr/local/bin/xray", "version").Output(); e == nil && len(strings.Fields(string(out))) > 1 {
		report["xray_version"] = strings.Fields(string(out))[1]
	}
	if out, e := exec.Command("uname", "-r").Output(); e == nil {
		report["kernel"] = strings.TrimSpace(string(out))
	}
	if out, e := exec.Command("sysctl", "-n", "net.ipv4.tcp_congestion_control").Output(); e == nil {
		report["congestion"] = strings.TrimSpace(string(out))
	}
	if out, e := exec.Command("df", "-h", "/").Output(); e == nil {
		report["disk"] = strings.TrimSpace(string(out))
	}
	if out, e := exec.Command("free", "-m").Output(); e == nil {
		report["memory_mb"] = strings.TrimSpace(string(out))
	}
	if out, e := exec.Command("systemctl", "is-active", "xray", "nginx", "xkit-panel", "fail2ban").Output(); e == nil {
		report["services"] = strings.TrimSpace(string(out))
	}
	// последние ошибки xray
	if out, e := exec.Command("journalctl", "-u", "xray", "--no-pager", "-n", "20", "--priority=err").Output(); e == nil {
		report["xray_errors"] = strings.TrimSpace(string(out))
	}
	// последние 20 строк xray log (accepted/rejected — важно для диагностики)
	if out, e := exec.Command("journalctl", "-u", "xray", "--no-pager", "-n", "20").Output(); e == nil {
		report["xray_log_tail"] = strings.TrimSpace(string(out))
	}
	// nginx error log
	if out, e := exec.Command("tail", "-20", "/var/log/nginx/error.log").Output(); e == nil {
		report["nginx_errors"] = strings.TrimSpace(string(out))
	}
	// routing rules
	if data, e := os.ReadFile("/usr/local/etc/xray/config.json"); e == nil {
		var cfg map[string]any
		httpx.UnmarshalLogged(data, &cfg)
		if rt, ok := cfg["routing"].(map[string]any); ok {
			report["routing_rules"] = rt["rules"]
		}
	}
	// inbounds (без ключей/UUID — только tag/port/protocol/security/enabled)
	if ibs, e := a.Store.AllInbounds(); e == nil {
		var ibList []map[string]any
		for _, ib := range ibs {
			ibList = append(ibList, map[string]any{"tag": ib.Tag, "port": ib.Port, "protocol": ib.Protocol, "network": ib.Network, "security": ib.Security, "enabled": ib.Enabled, "hidden": ib.Hidden, "in_sub": ib.InSub})
		}
		report["inbounds"] = ibList
	}
	// В отчёт идут проверки UFW, а не адреса и метки из списка правил.
	// cert expiry
	certPath := "/etc/letsencrypt/live/" + a.domain() + "/fullchain.pem"
	if out, e := exec.Command("openssl", "x509", "-enddate", "-noout", "-in", certPath).Output(); e == nil {
		report["cert_expiry"] = strings.TrimSpace(string(out))
	}
	// doctor checks results (запускаем проверки и включаем результат)
	// (вызов doctorRun напрямую — переиспользуем логику)
	report["doctor_checks"] = a.Checks()
	// ноды (без SSH-ключей/паролей)
	if nodes, e := a.Store.AllNodes(); e == nil {
		var nList []map[string]any
		for _, n := range nodes {
			nList = append(nList, map[string]any{"id": n.ID, "name": n.Name, "country": n.Country, "host": n.Host, "enabled": n.Enabled, "health": n.Health})
		}
		report["nodes"] = nList
	}
	sanitizeReport(report)
	httpx.WriteJSON(w, report)
}

// sanitizeReport — убирает компрометирующие данные из отчёта для комьюнити:
// IP-адреса, email клиентов, домены, имена нод/хосты. Остаётся только диагностика.
// AUDIT-4c (Critical): sanitizeReport не маскировала IPv6, .dev/.app и др. TLD,
// и не sanitized Check.ID (строится как node_<Name>_<check>, может содержать хост).
var reIPv4 = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
var reIPv6 = regexp.MustCompile(`[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}`)
var reEmail = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
var reDomain = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\b`)
var reDomainInID = regexp.MustCompile(`(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})`)

func sanitizeStr(v string) string {
	v = reEmail.ReplaceAllString(v, "<email>")
	v = reIPv4.ReplaceAllString(v, "<ip>")
	v = reIPv6.ReplaceAllString(v, "<ip>")
	v = reDomain.ReplaceAllString(v, "<domain>")
	return v
}

func sanitizeReport(m map[string]any) {
	// xray_log_tail: содержит IP клиентов + посещённые домены — убираем целиком
	delete(m, "xray_log_tail")
	delete(m, "ufw_status")
	// nodes: host убираем, имена оставляем (пользователь сам их называл, но лучше обобщить)
	if nodes, ok := m["nodes"].([]map[string]any); ok {
		for i, n := range nodes {
			delete(n, "host")
			n["name"] = fmt.Sprintf("node-%d", i+1)
			nodes[i] = n
		}
	}
	delete(m, "domain")
	for k, v := range m {
		switch val := v.(type) {
		case string:
			m[k] = sanitizeStr(val)
		case []any:
			m[k] = sanitizeSlice(val)
		case []map[string]any:
			for _, item := range val {
				sanitizeReport(item)
			}
		case map[string]any:
			sanitizeReport(val)
		}
	}
	// doctor_checks: имена нод в ID/name/detail → обобщить
	if checks, ok := m["doctor_checks"].([]Check); ok {
		for i, c := range checks {
			c.NodeID, c.Code, c.Key, c.Domain, c.Stamp = "", "", "", "", ""
			if c.ID == "cert_renewal" {
				c.TLSTemplate, c.TLSMethod, c.TLSHook, c.TLSWebroot, c.TLSTimer = false, false, false, false, false
				c.Fixable, c.FixLabel = false, ""
			}
			if c.ID == "ssh_fallback" || c.ID == "ssh_primary" {
				c.Fixable, c.FixLabel = false, ""
			}
			c.ID = reDomainInID.ReplaceAllString(c.ID, "<domain>")
			c.ID = reIPv6.ReplaceAllString(c.ID, "<ip>")
			c.ID = reIPv4.ReplaceAllString(c.ID, "<ip>")
			c.Name = sanitizeStr(c.Name)
			c.Detail = sanitizeStr(c.Detail)
			checks[i] = c
		}
	}
}

func sanitizeSlice(arr []any) []any {
	for i, v := range arr {
		switch val := v.(type) {
		case string:
			arr[i] = sanitizeStr(val)
		case map[string]any:
			sanitizeReport(val)
		case []any:
			arr[i] = sanitizeSlice(val)
		}
	}
	return arr
}
