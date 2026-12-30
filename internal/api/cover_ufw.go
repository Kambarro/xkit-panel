package api

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed doctor_camo_port.py
var coverUFWScript string

func newCoverOwner() string { return randHex(16) }

// The caller owns the site check and the saved binding. A label found in
// UFW alone is not consent to remove a rule or to adopt it as our own.
func (s *Server) inspectCoverUFW(ctx context.Context, port int) (state, stamp, owner string) {
	result := strings.Fields(s.coverUFW(ctx, port, "inspect", "", ""))
	if len(result) == 1 && result[0] == "off" {
		return "off", "", ""
	}
	if len(result) == 2 && (result[0] == "missing" || result[0] == "allowed") {
		return result[0], result[1], ""
	}
	if len(result) == 3 && (result[0] == "owned" || result[0] == "legacy") {
		return result[0], result[1], result[2]
	}
	return "unknown", "", ""
}

func (s *Server) applyCoverUFW(ctx context.Context, port int, enable bool, stamp, owner string) error {
	mode := "disable"
	if enable {
		mode = "enable"
	}
	if len(stamp) == 64 && owner != "" && len(owner) <= 64 {
		switch s.coverUFW(ctx, port, mode, stamp, owner) {
		case "committed":
			return nil
		case "restored":
			return fmt.Errorf("Не удалось изменить TCP %d. Прежние правила UFW подтверждены", port)
		case "manual", "":
			return fmt.Errorf("Проверьте TCP %d в UFW вручную: результат изменения не подтверждён", port)
		}
	}
	return errors.New("Условия изменились. Запустите проверку UFW заново")
}

func (s *Server) coverUFW(ctx context.Context, port int, mode, stamp, owner string) string {
	if ctx.Err() != nil || port < 1024 || port > 65535 || port == 8080 || port == 8081 || port == 62789 {
		return "blocked"
	}
	for _, addr := range []string{os.Getenv("XKIT_LISTEN"), os.Getenv("XKIT_XRAY_API")} {
		if addr != "" {
			_, raw, err := net.SplitHostPort(addr)
			n, e := strconv.Atoi(raw)
			if err != nil || e != nil || n == port {
				return "blocked"
			}
		}
	}
	writing := mode != "inspect"
	budget := 8 * time.Second
	if writing {
		budget = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var ssh string
	if s.store != nil {
		err := s.store.DB().QueryRowContext(ctx, `SELECT value FROM settings WHERE key='ssh_port'`).Scan(&ssh)
		if !errors.Is(err, sql.ErrNoRows) && (err != nil || ssh == "" || ssh == strconv.Itoa(port)) {
			return "blocked"
		}
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-IB", "-c", coverUFWScript, mode, strconv.Itoa(port), ssh, stamp, owner)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	if writing {
		// Stop the writer, not the supervisor holding ufw.lock. Leave separate
		// budgets for both reversals and a fresh verification (4s each).
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 15 * time.Second
	}
	out, err := cmd.Output()
	if err != nil && (!writing || ctx.Err() == nil || cmd.ProcessState == nil || !cmd.ProcessState.Success()) {
		return ""
	}
	return strings.TrimSpace(string(out))
}
