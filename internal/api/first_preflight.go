package api

import (
	"context"
	"crypto/tls"
	"syscall"
	"time"
)

// Probe a local port without listening, opening the firewall or reserving it
// across requests. Activation must still succeed after the user confirms.
func firstPortFree(port int, udp bool) bool {
	kind := syscall.SOCK_STREAM
	if udp {
		kind = syscall.SOCK_DGRAM
	}
	fd, err := syscall.Socket(syscall.AF_INET, kind|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	return syscall.Bind(fd, &syscall.SockaddrInet4{Port: port}) == nil
}

// Read-only for both the preview and the final check under the job lock.
func (s *Server) firstPreflight(ctx context.Context, state setupProgress) string {
	if !validSetupChoice(state.Selected) || !s.ownsCleanSetup(state) {
		return "changed"
	}
	if s.xray == nil || !s.xray.InboundExists(ctx, realityAnchorTag) {
		return "xray"
	}
	anchor, err := s.store.GetInbound(realityAnchorTag)
	if err != nil || anchor == nil || !anchor.Enabled {
		return "reality"
	}
	if state.RealityInSub == nil || anchor.InSub != *state.RealityInSub {
		return "changed"
	}
	for _, id := range state.Selected {
		switch id {
		case "reality":
			continue
		case "amnezia":
			cfg, err := s.store.GetAWGServer()
			if err != nil || cfg == nil || s.ctrl == nil || (!cfg.Enabled && !firstPortFree(cfg.Port, true)) {
				return id
			}
			continue
		case "hysteria2":
			dir := "/etc/letsencrypt/live/" + s.domain + "/"
			cert, err := tls.LoadX509KeyPair(dir+"fullchain.pem", dir+"privkey.pem")
			if err != nil || cert.Leaf == nil || time.Now().Before(cert.Leaf.NotBefore) || time.Now().After(cert.Leaf.NotAfter) {
				return "certificate"
			}
		}
		ib, err := s.store.GetInbound(firstTag(id))
		if err != nil {
			return id
		}
		if ib != nil && ib.Enabled {
			continue
		}
		port := s.freePort(protoPresets[id].BasePort)
		if ib != nil {
			port = ib.Port
		}
		if !firstPortFree(port, id == "hysteria2") {
			return id
		}
	}
	return ""
}
