package doctorapi

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

//go:embed renewal.py
var renewalBase string

//go:embed tls_transaction.py
var renewalTransaction string

var renewalWorker = renewalBase + "\n" + renewalTransaction

var renewalName = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// InspectRenewal reads configuration only. No ACME, challenge or nginx test.
func InspectRenewal(ctx context.Context, domain string) Check {
	c := Check{ID: "cert_renewal", Name: "Автопродление TLS", Status: "unknown"}
	if net.ParseIP(domain) != nil {
		c.Detail = "Для IP-адреса проверка доменного сертификата не применяется"
		return c
	}
	c.Status, c.Detail = runRenewal(ctx, "inspect", domain, 6*time.Second)
	return c
}

var renewalStamp = regexp.MustCompile(`^[0-9a-f]{64}$`)

func runRenewal(ctx context.Context, action, domain string, timeout time.Duration) (string, string) {
	return renewalCommand(ctx, action, domain, timeout, nil)
}

func renewalProcess(ctx context.Context, action, domain string) (*exec.Cmd, error) {
	if len(domain) > 246 || !renewalName.MatchString(domain) {
		return nil, errors.New("Не указан канонический домен Certbot")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-IB", "-c", renewalWorker, action, domain)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	// The worker must reap the separate Certbot session before the caller can
	// release its lock. A WaitDelay would SIGKILL only the Python supervisor.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	if action == "inspect" {
		cmd.WaitDelay = 12 * time.Second
	}
	return cmd, nil
}

func renewalCommand(ctx context.Context, action, domain string, timeout time.Duration, input []byte) (string, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd, err := renewalProcess(ctx, action, domain)
	if err != nil {
		return "unknown", err.Error()
	}
	cmd.Stdin = bytes.NewReader(input)
	// Linux ties Pdeathsig to the creating thread, not the whole process.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return renewalResult(cmd.Output())
}

func renewalResult(out []byte, err error) (string, string) {
	status, detail, found := strings.Cut(strings.TrimSpace(string(out)), ":")
	if found && detail != "" && !strings.ContainsAny(detail, "\r\n") {
		if status == "error" || (err == nil && (status == "ok" || status == "unknown" || status == "warn")) {
			return status, detail
		}
	}
	return "unknown", "Не удалось подтвердить автопродление: проверьте Python 3 и настройки Certbot вручную"
}

// RenewalSite is computed exclusively from the validated local vhost, never an HTTP body.
type RenewalSite struct {
	Old        string `json:"old"`
	New        string `json:"new"`
	Stamp      string `json:"stamp"`
	Companions string `json:"companions"`
	Bootstrap  bool   `json:"bootstrap"`
}

func (site RenewalSite) run(ctx context.Context, action, domain string, timeout time.Duration) (string, error) {
	data, err := json.Marshal(site)
	if err != nil {
		return "", err
	}
	status, detail := renewalCommand(ctx, action, domain, timeout, data)
	if status != "ok" {
		return "", errors.New(detail)
	}
	return detail, nil
}

func (site RenewalSite) Plan(ctx context.Context, domain string, c *Check) error {
	answer, err := site.run(ctx, "plan", domain, 8*time.Second)
	if err != nil {
		return err
	}
	stamp, changes, ok := strings.Cut(answer, ":")
	if !ok || !renewalStamp.MatchString(stamp) || len(changes) != 5 || strings.Trim(changes, "01") != "" {
		return errors.New("Не подтверждён план настройки TLS")
	}
	c.Stamp = stamp
	c.TLSTemplate, c.TLSMethod, c.TLSHook, c.TLSWebroot, c.TLSTimer = changes[0] == '1', changes[1] == '1', changes[2] == '1', changes[3] == '1', changes[4] == '1'
	return nil
}

var preparedRenewal = regexp.MustCompile(`^prepared:([0-9a-f]{32}):ok:([^\r\n]+)$`)

// Apply keeps the worker and its Certbot lock alive through the caller's site check.
func (site RenewalSite) Apply(ctx context.Context, domain string, verify func(context.Context, Check) error) error {
	if verify == nil || !renewalStamp.MatchString(site.Stamp) {
		return errors.New("Повторите диагностику TLS")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	cmd, err := renewalProcess(ctx, "prepare", domain)
	if err != nil {
		return err
	}
	// A lost parent must let the supervisor compensate, not kill it mid-rollback.
	cmd.SysProcAttr.Pdeathsig = syscall.SIGTERM
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() {
		// Even a panic in verify must not release the caller's lock during rollback.
		if cmd.ProcessState == nil {
			in.Close()
			cmd.Wait()
		}
	}()
	reader := bufio.NewReader(out)
	err = json.NewEncoder(in).Encode(site)
	if err != nil {
		in.Close()
	}
	line, readErr := reader.ReadString('\n')
	ready := preparedRenewal.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
	voted := false
	if err == nil && readErr == nil && ready != nil && ctx.Err() == nil {
		// Leave time for the pipe write within the worker's 15-second deadline.
		voteCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		check := Check{ID: "cert_renewal", Name: "Автопродление TLS", Status: "ok", Detail: ready[2]}
		if err = verify(voteCtx, check); err == nil && voteCtx.Err() == nil {
			_, err = io.WriteString(in, "commit:"+ready[1]+"\n")
			voted = err == nil
		}
		stop()
		line = ""
	}
	in.Close() // EOF vetoes the transaction, including on cancellation.
	rest, drainErr := io.ReadAll(reader)
	status, detail := renewalResult(append([]byte(line), rest...), cmd.Wait())
	if status != "ok" {
		return errors.Join(err, errors.New(detail))
	}
	if !voted || drainErr != nil {
		return errors.New("Не подтверждено завершение настройки TLS")
	}
	return ctx.Err()
}

func RecoverRenewal(ctx context.Context, domain string) error {
	_, err := (RenewalSite{}).run(ctx, "recover", domain, 60*time.Second)
	return err
}
