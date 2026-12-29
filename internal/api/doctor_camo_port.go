package api

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
)

//go:embed doctor_camo_port.py
var camoPortScript string

func (s *Server) doctorCamoPort(ctx context.Context) (DoctorCheck, string) {
	c := DoctorCheck{ID: "camo_tcp", Name: "Сайт Hysteria2 · TCP 8443", Status: "unknown", Detail: "Не удалось проверить UFW"}
	state, stamp := s.camoPort(ctx, "")
	switch state {
	case "off":
		c.Status, c.Detail = "info", "UFW выключен. Правила не менялись"
	case "site":
		c.Status, c.Detail = "warn", "Не подтверждено, что TCP 8443 обслуживает сайт XKIT"
	case "ssh":
		c.Status, c.Detail = "warn", "Проверьте порт SSH перед изменением UFW"
	case "policy":
		c.Status, c.Detail = "warn", "Проверьте правила UFW вручную: доступ ограничен или настройки нестандартны"
	case "ok":
		c.Status, c.Detail = "ok", "Сайт отвечает локально. UFW разрешает TCP 8443. Доступ из интернета не проверялся"
	case "missing":
		if validCamoStamp(stamp) {
			c.Status, c.Detail = "warn", "Сайт отвечает локально, но в UFW нет разрешения для TCP 8443"
			c.Fixable, c.FixLabel = true, "Открыть порт"
			return c, stamp
		}
	}
	return c, ""
}

func validCamoStamp(stamp string) bool {
	if len(stamp) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(stamp)
	return err == nil
}

// The owner-confirmed maintenance job already holds .restore.lock.
func (s *Server) openCamoPort(ctx context.Context, stamp string) error {
	if validCamoStamp(stamp) {
		state, _ := s.camoPort(ctx, stamp)
		switch state {
		case "committed":
			return nil
		case "restored":
			return errors.New("Не удалось открыть TCP 8443. Прежние правила UFW подтверждены")
		case "manual", "":
			return errors.New("Проверьте TCP 8443 в UFW вручную: результат изменения не подтверждён")
		}
	}
	return errors.New("Условия изменились. Запустите проверку заново")
}

func (s *Server) camoPort(ctx context.Context, stamp string) (string, string) {
	if ctx.Err() != nil {
		return "", ""
	}
	conf, _, err := panelNginxFile(nginxConfPath)
	if err != nil {
		return "site", ""
	}
	if _, err = splitNginxAPI(conf, s.apiPrefix, s.domain); err != nil {
		return "site", ""
	}
	ssh, err := strconv.Atoi(securityapi.MasterSSHPort(s.store))
	if err != nil || ssh < 1 || ssh > 65535 || ssh == 8443 {
		return "ssh", ""
	}
	budget := 8 * time.Second
	if stamp != "" {
		// Losing the HTTP connection must not kill compensation midway.
		ctx = context.WithoutCancel(ctx)
		budget = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-IB", "-c", camoPortScript, s.domain, fmt.Sprintf("%x", sha256.Sum256([]byte(conf))), strconv.Itoa(ssh), stamp)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	if stamp != "" {
		// Stop the writer, not the supervisor holding ufw.lock. Reserve time
		// for two independent reversals and a fresh verification (4s each).
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 15 * time.Second
	}
	out, err := cmd.Output()
	if err != nil {
		// CommandContext reports the deadline even on a clean supervisor exit.
		if ctx.Err() != nil && cmd.ProcessState != nil && cmd.ProcessState.Success() && string(out) == "restored\n" {
			return "restored", ""
		}
		return "", ""
	}
	state, key, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	return state, key
}
