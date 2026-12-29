package doctorapi

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var errUnknownCheck = errors.New("unknown check id")
var certificateName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}[a-zA-Z0-9]$`)

// Checking a live certificate and checking the next renewal are different questions.
// Only an understood renewal policy may offer the existing manual renew action.
func (a *API) tlsChecks(ctx context.Context, domain string) []Check {
	if net.ParseIP(domain) != nil {
		return []Check{{ID: "cert", Name: "Сертификат TLS", Status: "info", Detail: "Установка по IP: автопродление домена не применяется"}}
	}
	leaf := certificateCheck(domain)
	renew := Check{ID: "cert_renewal", Name: "Автопродление TLS", Status: "unknown", Detail: "Не удалось проверить настройки Certbot"}
	if a.CheckRenewal != nil && certificateName.MatchString(domain) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if v := a.CheckRenewal(ctx, domain); ctx.Err() == nil && v.ID == renew.ID && v.Detail != "" {
			renew = v
		}
	}
	renew.Fixable, renew.Repairable, renew.FixLabel = false, false, ""
	if renew.Status != "ok" {
		leaf.Fixable, leaf.FixLabel = false, ""
	}
	return []Check{leaf, renew}
}

func certificateCheck(domain string) Check {
	c := Check{ID: "cert", Name: "Сертификат TLS", Status: "unknown", Detail: "Проверьте домен и сертификат"}
	if !certificateName.MatchString(domain) {
		return c
	}
	data, err := os.ReadFile(filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem"))
	if os.IsNotExist(err) {
		c.Status, c.Detail = "error", "Сертификат не найден. Проверьте домен и настройку HTTPS"
		return c
	}
	block, _ := pem.Decode(data)
	if err != nil || block == nil {
		return c
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.VerifyHostname(domain) != nil || cert.NotBefore.After(time.Now()) {
		return c
	}
	left := time.Until(cert.NotAfter)
	c.Status, c.Detail = "ok", fmt.Sprintf("Действителен ещё %d дн.", int(left.Hours()/24))
	if left <= 14*24*time.Hour {
		c.Status, c.Detail = "warn", fmt.Sprintf("Истекает через %d дн.", max(1, int(left.Hours()/24)))
		if left <= 0 {
			c.Status, c.Detail = "error", "Сертификат истёк"
		}
		if info, e := os.Stat(filepath.Join("/etc/letsencrypt/renewal", domain+".conf")); e == nil && info.Mode().IsRegular() {
			c.Fixable, c.FixLabel = true, "Продлить"
		}
	}
	return c
}

func serviceCheck(id, name string) Check {
	c := Check{ID: id, Name: name, Status: "unknown", Detail: "Состояние службы не подтверждено"}
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", id).Output()
	state := strings.TrimSpace(string(out))
	var exit *exec.ExitError
	if err == nil && state == "active" {
		c.Status, c.Detail = "ok", "Работает"
	} else if errors.As(err, &exit) && exit.ExitCode() == 3 && (state == "inactive" || state == "failed") {
		c.Status, c.Detail, c.Fixable, c.FixLabel = "error", "Не работает", true, "Запустить"
	}
	return c
}

func (a *API) backupCheck() Check {
	c := Check{ID: "backup", Name: "Бэкап", Status: "unknown", Detail: "Хранилище копий недоступно"}
	mgr := a.backupMgr()
	if mgr == nil || a.Store == nil {
		return c
	}
	if _, err := mgr.Encrypted(); err != nil {
		c.Detail = "Не удалось проверить настройки защиты копий"
		return c
	}
	enabled, err := a.Store.GetSettingChecked("backup_enabled", "")
	if err != nil {
		return c
	}
	switch enabled {
	case "0", "protected:0":
		c.Status, c.Detail = "info", "Автоматическое создание копий отключено"
		return c
	case "1", "protected:1":
	default:
		return c
	}
	for _, item := range mgr.List() {
		if item["verified"] != true || item["size"].(int64) <= 0 {
			continue
		}
		age := time.Since(time.Unix(item["time"].(int64), 0))
		if age < 0 {
			return c
		}
		ttl := 7 * 24 * time.Hour
		if s := mgr.Settings(); s.Enabled && s.IntervalH > 0 && s.IntervalH < 24*7 {
			ttl = time.Duration(s.IntervalH+1) * time.Hour
		}
		if age < ttl {
			c.Status, c.Detail = "ok", fmt.Sprintf("Последний: %d дн. назад", int(age.Hours()/24))
			return c
		}
		break
	}
	c.Status, c.Detail, c.Fixable, c.FixLabel = "warn", "Нет свежей проверенной резервной копии", true, "Создать копию"
	return c
}

// Restore never guesses at a cause from a failed subscription request or a missing file.
func (a *API) Restore(r *http.Request, id string) error {
	ctx := r.Context()
	switch id {
	case "cert":
		domain := a.domain()
		if !a.tlsChecks(ctx, domain)[0].Fixable {
			return errors.New("Продление не требуется или не настроено")
		}
		if exec.CommandContext(ctx, "certbot", "renew", "--quiet", "--cert-name", domain).Run() != nil || certificateCheck(domain).Status != "ok" {
			return errors.New("Продление сертификата не подтверждено")
		}
		if exec.CommandContext(ctx, "nginx", "-t").Run() != nil || exec.CommandContext(ctx, "systemctl", "reload", "nginx").Run() != nil {
			return errors.New("Сертификат обновлён, применение в Nginx не подтверждено")
		}
		if a.CheckMasterCamo == nil {
			return errors.New("HTTPS не проверен")
		}
		if status, _ := a.CheckMasterCamo(domain); status != "ok" {
			return errors.New("Проверьте HTTPS и сайт после продления")
		}
	case "nginx":
		if !serviceCheck(id, id).Fixable || exec.CommandContext(ctx, "nginx", "-t").Run() != nil {
			return errors.New("Запуск не требуется или конфигурация Nginx не подтверждена")
		}
		if exec.CommandContext(ctx, "systemctl", "start", id).Run() != nil || serviceCheck(id, id).Status != "ok" {
			return errors.New("Запуск Nginx не подтверждён")
		}
	case "xray":
		if a.RestoreXray == nil || !serviceCheck(id, id).Fixable {
			return errors.New("Не подтверждена остановка Xray")
		}
		return a.RestoreXray(ctx)
	case "reality", "reality_access":
		return a.fixReality(r)
	case "f2b":
		if a.FixFail2ban == nil {
			return os.ErrPermission
		}
		return a.FixFail2ban(r)
	case "geo":
		return restoreGeo(ctx, "/usr/local/share/xray", downloadGeo)
	case "backup":
		if !a.backupCheck().Fixable {
			return errors.New("Хранилище недоступно или уже есть свежая копия")
		}
		path, err := a.backupMgr().Create(ctx)
		if err != nil {
			return errors.New("Не удалось создать копию. Проверьте место на диске")
		}
		if fi, e := os.Stat(path); e != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || a.backupCheck().Status != "ok" {
			return errors.New("Новая копия не подтверждена")
		}
	default:
		if tag, ok := strings.CutPrefix(id, "hy2_"); ok && tag != "" {
			return a.fixHysteria2(tag)
		}
		return errUnknownCheck
	}
	return ctx.Err()
}
