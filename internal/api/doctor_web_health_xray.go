package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only the installer-owned REALITY anchor forwarding locally to this nginx
// can be diagnosed via the 443/8443 comparison. Never probe a custom dest.
func (s *Server) webXrayConfig() []byte {
	if s.xray == nil || s.xray.Addr() != "127.0.0.1:62789" || s.store == nil || s.ctrl == nil || masterConfigPath != "/usr/local/etc/xray/config.json" {
		return nil
	}
	unit, _, err := panelNginxFile("/etc/systemd/system/xray.service")
	if err != nil || fmt.Sprintf("%x", sha256.Sum256([]byte(unit))) != "c310bd2fe8a8b0ce5a1164733811bfeeea2da2bd84b161f93af3fc7fcbb0e5f2" {
		return nil
	}
	st, err := os.Lstat(masterConfigPath)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&022 != 0 || st.Size() > 32<<20 {
		return nil
	}
	stat := st.Sys().(*syscall.Stat_t)
	if stat.Nlink != 1 || int(stat.Uid) != os.Geteuid() {
		return nil
	}
	data, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return nil
	}
	var cfg struct {
		API struct {
			Listen   string
			Services []string
		}
		Inbounds []struct {
			Tag, Protocol, Listen string
			Port                  int
			StreamSettings        struct {
				Security        string
				RealitySettings struct {
					Dest, Target string
					ServerNames  []string
				}
			}
		}
	}
	if json.Unmarshal(data, &cfg) != nil || cfg.API.Listen != s.xray.Addr() || !slices.Contains(cfg.API.Services, "StatsService") || !slices.Contains(cfg.API.Services, "HandlerService") || !slices.Contains(cfg.API.Services, "RoutingService") {
		return nil
	}
	anchor, err := s.store.GetInbound(realityAnchorTag)
	if err != nil || anchor == nil || !anchor.Enabled || anchor.Port != 443 || anchor.Security != "reality" || anchor.Protocol != "vless" {
		return nil
	}
	var stored struct{ RealitySettings struct{ Dest string } }
	if json.Unmarshal([]byte(anchor.Stream), &stored) != nil {
		return nil
	}
	dest := stored.RealitySettings.Dest
	switch dest {
	case "127.0.0.1:8443":
	case "127.0.0.1:9443":
		disp, e := s.store.GetInbound(dispatcherTag)
		if e != nil || disp == nil || !disp.Enabled || disp.Port != dispatcherPort || disp.Listen != "127.0.0.1" || disp.Security != "tls" || disp.Protocol != "vless" || !dispatcherSnapshot(*disp, *disp) {
			return nil
		}
	default:
		return nil
	}
	for _, ib := range cfg.Inbounds {
		r := ib.StreamSettings.RealitySettings
		if ib.Tag == realityAnchorTag && ib.Listen == "0.0.0.0" && ib.Port == 443 && ib.Protocol == "vless" && ib.StreamSettings.Security == "reality" && r.Dest == dest && r.Target == "" && slices.Contains(r.ServerNames, s.domain) {
			return data
		}
	}
	return nil
}

func (s *Server) webXrayReply(ctx context.Context, w *webSite) siteReply {
	site := w.probe(ctx, s.domain, "443")
	rpc, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	_, err := s.xray.OnlineUsers(rpc)
	if site == siteOK && err == nil {
		return siteOK
	}
	if code := status.Code(err); site == siteSilent && (code == codes.Unavailable || code == codes.DeadlineExceeded) && ctx.Err() == nil {
		return siteSilent
	}
	return siteUnknown
}

func (w *webSite) xrayStamp(pid string, data []byte) string {
	return w.stamp(fmt.Sprintf("xray_response:%s:%x", pid, sha256.Sum256(data)))
}

func (s *Server) inspectWebXray(ctx context.Context, w *webSite, c *DoctorCheck, stamps map[string]string) {
	c.Detail = "Штатный вход Xray не подтверждён. Автоматический перезапуск недоступен"
	pid := webServicePID(ctx, "xray")
	if pid == "" || !webSocket(ctx, pid, "443") || !webSocket(ctx, pid, "62789") {
		return
	}
	data := s.webXrayConfig()
	if data == nil {
		return
	}
	c.Detail = "Ответ Xray не подтверждён. Проверьте вход HTTPS и управление ядром вручную"
	reply := s.webXrayReply(ctx, w)
	if reply == siteOK {
		c.Status, c.Detail = "ok", "Проверены сайт через Xray и ответ ядра"
		return
	}
	if reply != siteSilent || s.webXrayReply(ctx, w) != siteSilent || w.probe(ctx, s.domain, "8443") != siteOK || webServicePID(ctx, "xray") != pid || exec.CommandContext(ctx, "/usr/local/bin/xray", "run", "-test", "-config", masterConfigPath).Run() != nil || ctx.Err() != nil {
		return
	}
	c.Status, c.Fixable, c.FixLabel = "error", true, "Перезапустить Xray"
	c.Detail = "Xray запущен, но вход HTTPS и управление ядром повторно не ответили. Перезапуск разорвёт активные соединения клиентов"
	stamps[c.ID] = w.xrayStamp(pid, data)
}

func (s *Server) tryRestartWebXray(ctx context.Context, w *webSite, stamp string) (string, error) {
	if !balancer.LockProbeConfig(ctx) {
		return "", errWebChanged
	}
	defer balancer.UnlockMasterConfig()
	pid := webServicePID(ctx, "xray")
	data := s.webXrayConfig()
	if pid == "" || data == nil || w.xrayStamp(pid, data) != stamp || ctx.Err() != nil {
		return "", errWebChanged
	}
	// Reconciliation can persist managed routes. Preserve the validated snapshot.
	backup := fmt.Sprintf("%s.doctor-%x.bak", masterConfigPath, sha256.Sum256(data))
	if !saveWebBackup(backup, data) {
		return "", errWebManual
	}
	live := s.webSite(ctx)
	if live == nil || live.stamp("") != w.stamp("") || !live.ownsSockets(ctx) || !webSocket(ctx, pid, "443") || !webSocket(ctx, pid, "62789") {
		return "", errWebChanged
	}
	// The core may have recovered while we waited for the configuration lock.
	if s.webXrayReply(ctx, live) != siteSilent || !bytes.Equal(data, s.webXrayConfig()) || webServicePID(ctx, "xray") != pid || ctx.Err() != nil {
		return "", errWebChanged
	}
	// Unlike restart, try-restart cannot start a service the owner has stopped.
	job, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer stop()
	return pid, exec.CommandContext(job, "systemctl", "try-restart", "xray").Run()
}

// systemd can report a PID before the new process binds its gRPC socket.
func waitWebXray(ctx context.Context, old string) string {
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	for {
		pid := webServicePID(ctx, "xray")
		if pid != "" && pid != old {
			out, err := webListeners(ctx, "62789")
			if err != nil || len(out) > 0 && !ownsWebListeners(out, pid, "62789") {
				return ""
			}
			if len(out) > 0 {
				return pid
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (s *Server) restartWebXray(ctx context.Context, w *webSite, stamp string) error {
	pid, runErr := s.tryRestartWebXray(ctx, w, stamp)
	if pid == "" {
		return runErr
	}
	// Even a lost job reply may mean the process changed and users need restoring.
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer stop()
	current := waitWebXray(ctx, pid)
	if current == "" || w.xrayStamp(pid, s.webXrayConfig()) != stamp {
		return errWebManual
	}
	owned := func() bool {
		return webServicePID(ctx, "xray") == current && webSocket(ctx, current, "62789")
	}
	if !owned() || s.xray.Reconnect() != nil || !owned() {
		return errWebManual
	}
	if !s.fleetRoutesReady(ctx) && s.ctrl.SyncRulesChecked(ctx) != nil {
		return errWebManual
	}
	// RestoreInbounds also enables default masking and can switch REALITY
	// to another destination with a second restart. Replay only existing entries.
	ibs, err := s.store.AllInbounds()
	if err != nil || !owned() {
		return errWebManual
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	for _, ib := range ibs {
		if !ib.Enabled || ib.Tag == "api" || ib.Tag == "api-in" || !userProto(ib.Protocol) {
			continue
		}
		if ib.Protocol != "hysteria2" && ib.Protocol != "hysteria" && !s.xrayInboundExists(ctx, ib.Tag) {
			if err := s.xray.AddInbound(ctx, buildInboundJSON(ib)); err != nil {
				return errWebManual
			}
		}
		s.addClientsToInbound(req, ib)
	}
	if s.webXrayConfig() == nil || !s.fleetMasterReady(ctx) || !s.doctorRealityReady(ctx) || s.webXrayReply(ctx, w) != siteOK || !owned() || ctx.Err() != nil || runErr != nil {
		return errWebManual
	}
	return nil
}
