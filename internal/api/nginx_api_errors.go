package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/nginxlock"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/util"
)

const nginxUpdating = "        error_page 502 504 = @updating;\n"

// Nested locations inherit the page's body limit, headers and timeouts.
const nginxAPI = `        location /$SECRET/api/ {
            proxy_pass http://127.0.0.1:8080/$SECRET/api/;
            proxy_intercept_errors off;
            error_page 502 = @api_502;
            error_page 504 = @api_504;
        }
    }
    location @api_502 {
        default_type application/json;
        return 502 '{"error":"Bad Gateway"}';
    }
    location @api_504 {
        default_type application/json;
        return 504 '{"error":"Gateway Timeout"}';
`

var errUnknownNginx = errors.New("нестандартный или неполный xkit-panel.conf, требуется ручная проверка")

// Reusing a valid leaf does not make an arbitrary Certbot configuration ours.
// Only the installer vhost with the exact domain, ACME root and secret may opt in.
func masterRenewalVhost(path, prefix, domain string) bool {
	return renewalVhostStamp(path, prefix, domain) != ""
}

func renewalVhostStamp(path, prefix, domain string) string {
	conf, _, err := panelNginxFile(path)
	if err != nil || !strings.Contains(conf, "ssl_certificate /etc/letsencrypt/live/"+domain+"/fullchain.pem;") ||
		!strings.Contains(conf, "location /.well-known/acme-challenge/ { root /var/www/xkit-acme;") {
		return ""
	}
	if _, err = splitNginxAPI(conf, prefix, domain); err != nil {
		return ""
	}
	if path == nginxConfPath && coverFilesPresent() {
		// The deploy hook reloads all vhosts. Pin the managed set as well,
		// without requiring an unexpired leaf before certificate renewal.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		layout := coverFiles(ctx, domain, conf)
		if layout == nil || len(layout.owners) == 0 {
			return ""
		}
		conf = layout.dump()
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(conf)))
}

func splitNginxAPI(conf, prefix, domain string) (string, error) {
	if !regexp.MustCompile(`^/[0-9a-f]{16}$`).MatchString(prefix) || !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`).MatchString(domain) {
		return "", errUnknownNginx
	}
	addition := strings.ReplaceAll(nginxAPI, "/$SECRET", prefix)
	old := strings.ReplaceAll(conf, nginxUpdating+addition, nginxUpdating)
	updated := strings.ReplaceAll(old, nginxUpdating, nginxUpdating+addition)
	if (conf != old && conf != updated) || !stockPanelNginx(old, prefix, domain) {
		return "", errUnknownNginx
	}
	return updated, nil
}

// Pin the entire installer heredoc, not just two matching fragments in a
// possibly custom vhost. Undo only substitutions made by XKIT itself.
func stockPanelNginx(conf, prefix, domain string) bool {
	const oldTG = "# XKIT-TGWEB\nlocation /"
	if strings.Contains(conf, "$TGWEB") {
		return false
	}
	if _, rest, ok := strings.Cut(conf, "# XKIT-TGWEB-LOC\nlocation ^~ /"); ok {
		slug, _, _ := strings.Cut(rest, "/")
		bare := removeTGWebBlock(conf)
		if !isValidSlug(slug) || slug == prefix[1:] || insertTGWebBlock(bare, slug) != conf {
			return false
		}
		conf = bare
	} else if _, rest, ok := strings.Cut(conf, oldTG); ok {
		// Before 265a555: one TLS location, ten lowercase base64 characters
		// from seven bytes, and an extra newline from the shell heredoc.
		slug, _, _ := strings.Cut(rest, "/")
		if !regexp.MustCompile(`^[a-z0-9]{9}[agqw]$`).MatchString(slug) {
			return false
		}
		conf = strings.Replace(conf, oldTG+slug+"/", oldTG+"$TGWEB/", 1)
	}
	cert := "/etc/letsencrypt/live/" + domain
	if strings.Contains(conf, "ssl_certificate /etc/xkit-panel/tls/") {
		cert = "/etc/xkit-panel/tls"
	}
	root := "/var/www/camo"
	if strings.Contains(conf, "root /var/www/camo-custom;") {
		root += "-custom"
	}
	if regexp.MustCompile(`\$(SECRET|DOMAIN|CERT_DIR|CAMO_DIR)`).MatchString(conf) {
		return false
	}
	normalized := strings.NewReplacer(
		"server_name "+domain+";", "server_name $DOMAIN;",
		cert+"/", "$CERT_DIR/",
		"root "+root+";", "root $CAMO_DIR;",
		prefix, "/$SECRET",
	).Replace(conf)
	// Only the installer removed the public listener. Normalize for comparison,
	// never reintroduce it into a migration or a restored vhost.
	const local = "    listen 127.0.0.1:8443 ssl;\n"
	normalized = strings.Replace(normalized, local+"    server_name ", local+"    listen 8443 ssl;\n    server_name ", 1)
	const http4 = "    listen 80;\n"
	normalized = strings.Replace(normalized, http4+"    listen [::]:80;\n    server_name ", http4+"    server_name ", 1)
	// An explicit bind prevents nginx from merging the plaintext fallback
	// into a concurrent wildcard. Only normalize the stock loopback address.
	normalized = strings.Replace(normalized, "    listen 127.0.0.1:8081 bind;\n", "    listen 127.0.0.1:8081;\n", 1)
	switch fmt.Sprintf("%x", sha256.Sum256([]byte(normalized))) {
	case "5bc53d5d0cb116d740ce083b7f4df4cc41abacea72d49f3fe88ce67994c54e6a", // 864c4c6 with original Telegram Web
		"3cf9f676a14426d44f6be298a6555f7f9dcd2cecb5c33e6c82425086c4936456", // baf0b34..3cbd6d7 with original Telegram Web
		"1ff4c0b12a135c095903d5b4dbead532d6941f5e3f595a4adfdee43631ddf7c6", // no explicit upload limit or ACME webroot
		"1a64fed7aee73938003052e522d9262b665283ecfc97cbf8755b2a0bfef489c3", // 1.9.5 (no explicit upload limit)
		"489a0feb269a95fa2610bbd0ae850eeaabe5c3171d347fd74f3250df86562527": // DEV.8
		return true
	}
	return false
}

func panelNginxFile(path string) (string, os.FileMode, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	stat := st.Sys().(*syscall.Stat_t)
	if (st.Mode() != 0600 && st.Mode() != 0640 && st.Mode() != 0644) || st.Size() > 64<<10 ||
		stat.Nlink != 1 || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != os.Getegid() {
		return "", 0, errUnknownNginx
	}
	b, err := os.ReadFile(path)
	return string(b), st.Mode(), err
}

// Caller holds the restore lock across read, validation, reload and rollback.
func migrateNginxAPI(path, prefix, domain string, run nginxRunFunc) error {
	old, mode, err := panelNginxFile(path)
	if err != nil {
		return err
	}
	next, err := splitNginxAPI(old, prefix, domain)
	if err != nil {
		return err
	}
	resume := next == old
	if !resume {
		if path == nginxConfPath && coverFilesPresent() {
			return errUnknownNginx
		}
		if err = run("nginx", "-t"); err != nil {
			return fmt.Errorf("исходный nginx -t: %w", err)
		}
	}
	// A matching file is not proof of reload. Record intent before rename and
	// acknowledge only after reload and readback, under the same Recovery lock.
	statePath := path + ".api-state"
	const applied = "applied\n"
	pending := fmt.Sprintf("pending %o %x\n", mode, sha256.Sum256([]byte(next)))
	state, perm, stateErr := panelNginxFile(statePath)
	if !errors.Is(stateErr, os.ErrNotExist) && (stateErr != nil || perm != 0600 || (state != pending && state != applied)) {
		return fmt.Errorf("проверьте состояние миграции %s", statePath)
	}
	if resume && state == applied {
		return nil
	}
	backup := path + ".pre-api.bak"
	b, m, e := panelNginxFile(backup)
	if resume {
		if errors.Is(e, os.ErrNotExist) && state == "" {
			return nil // fresh install, not a migration
		}
		if path == nginxConfPath && coverFilesPresent() {
			return errUnknownNginx
		}
		// Also handles interrupted migrations predating the state file.
		candidate, splitErr := splitNginxAPI(b, prefix, domain)
		if e != nil || m != 0600 || splitErr != nil || b == next || candidate != next {
			return fmt.Errorf("проверьте резерв %s и конфигурацию %s", backup, path)
		}
		old = b
	} else if errors.Is(e, os.ErrNotExist) {
		if err := util.WriteFileAtomic(backup, []byte(old), 0600); err != nil {
			return err
		}
	} else if e != nil || b != old || m != 0600 {
		return fmt.Errorf("проверьте существующий резерв %s", backup)
	}

	check := func(expected string) error {
		if data, perm, e := panelNginxFile(path); e != nil || data != expected || perm != mode {
			return fmt.Errorf("конфигурация изменилась, проверьте %s и %s", path, backup)
		}
		return nil
	}
	test := func(expected string) error {
		if err := run("nginx", "-t"); err != nil {
			return fmt.Errorf("nginx -t: %w", err)
		}
		return check(expected)
	}
	reload := func() error { return run("systemctl", "reload", "nginx") }
	// An interrupted legacy migration may have a valid backup but no marker.
	// Persist intent before either path can reload or roll back the candidate.
	if state != pending {
		if err := util.WriteFileAtomic(statePath, []byte(pending), 0600); err != nil {
			return err
		}
	}
	if !resume {
		if err := check(old); err != nil {
			return err
		}
		// WriteFileAtomic may fail *after* rename (directory fsync).
		err = util.WriteFileAtomic(path, []byte(next), mode)
	}
	if err == nil {
		err = test(next)
	}
	attempted := err == nil
	if attempted {
		err = reload()
	}
	if err == nil {
		if err := check(next); err != nil {
			return err
		}
		return util.WriteFileAtomic(statePath, []byte(applied), 0600)
	}
	if conflict := check(next); conflict != nil {
		return errors.Join(err, conflict)
	}
	rb := util.WriteFileAtomic(path, []byte(old), mode)
	if rb == nil {
		rb = test(old)
	}
	// A previous rollback may have restored the file but not reloaded nginx.
	if rb == nil && (attempted || resume || state == pending) {
		rb = errors.Join(reload(), check(old))
	}
	if rb != nil {
		return errors.Join(err, fmt.Errorf("ошибка отката, резерв %s: %w", backup, rb))
	}
	return fmt.Errorf("возвращён прежний xkit-panel.conf: %w", err)
}

// MigrateNginxAPI runs in the background, never on the HTTP startup path.
func (s *Server) MigrateNginxAPI() {
	if s.HealthURL() != panelupdate.PanelHealthURL {
		s.nginxAPIWarning(errUnknownNginx)
		return
	}
	run := func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// nginx diagnostics may contain the secret location. Never log stderr.
		if err := exec.CommandContext(ctx, args[0], args[1:]...).Run(); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(args, " "), err)
		}
		return nil
	}
	if err := s.migrateNginxAfterHealth(nginxConfPath, run, 30*time.Second); err != nil {
		s.nginxAPIWarning(err)
	}
}

func (s *Server) nginxAPIWarning(err error) {
	msg := "nginx: разделение ошибок API не выполнено: " + err.Error()
	log.Printf("WARN %s", msg)
	s.store.AddEvent("nginx", "warn", msg, "{}")
}

func (s *Server) migrateNginxAfterHealth(path string, run nginxRunFunc, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for panelupdate.CheckPanelHealth(s.HealthURL(), s.version, 2*time.Second) != nil {
		if time.Now().After(deadline) {
			return errors.New("не подтверждена готовность панели")
		}
		time.Sleep(500 * time.Millisecond)
	}
	release, err := nginxlock.Acquire()
	if err != nil {
		return err
	}
	defer release()
	if path == nginxConfPath {
		if err := s.recoverTLS(); err != nil {
			return err
		}
	}
	return resumeNginxAPI(path, s.apiPrefix, s.domain, run)
}

// A startup may finish an operation already journaled by an older panel,
// but it must never initiate a new vhost migration without consent.
func resumeNginxAPI(path, prefix, domain string, run nginxRunFunc) error {
	state, mode, err := panelNginxFile(path + ".api-state")
	if err == nil && state == "applied\n" && mode == 0600 {
		return nil
	}
	if os.IsNotExist(err) {
		if _, e := os.Lstat(path + ".pre-api.bak"); os.IsNotExist(e) {
			return nil
		}
		live, _, e := panelNginxFile(path)
		target, verify := splitNginxAPI(live, prefix, domain)
		if e != nil || verify != nil || target != live {
			return errUnknownNginx
		}
	}
	return migrateNginxAPI(path, prefix, domain, run)
}
