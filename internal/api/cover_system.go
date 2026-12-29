package api

import (
	"context"
	"strconv"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	"golang.org/x/sys/unix"
)

// Match the exact active handler. A socket or a similarly named preset is
// not proof that this is the selected public UDP input.
type systemCover struct{ s *Server }

func (d systemCover) checkTarget(ctx context.Context, ib store.Inbound) bool {
	s := d.s
	if s.xray == nil || s.firewallAPI().CoverTarget(ib.Tag, ib.Port) != nil {
		return false
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	client, err := xray.Dial(s.xray.Addr())
	if err != nil {
		return false
	}
	defer client.Close()
	live := firstLiveInbounds(probe, client.Handler)
	return xray.InboundMatches(live[ib.Tag], []byte(buildInboundJSON(ib)))
}

func (d systemCover) conflict(port int) bool {
	return d.s.firewallAPI().CoverConflict(port) != nil
}

func (d systemCover) inspectWeb(ctx context.Context, port int) (string, string, string) {
	snap := d.s.coverSnapshot(ctx, port)
	state, stamp := snap.state(port)
	if state != "ready" {
		return state, stamp, ""
	}
	return state, stamp, snap.owners[port]
}

func (d systemCover) inspectRules(ctx context.Context, port int) (string, string, string) {
	return d.s.inspectCoverUFW(ctx, port)
}

func (d systemCover) updateWeb(ctx context.Context, port int, enable bool, stamp, owner string) error {
	return d.s.applyCoverNginx(ctx, port, enable, stamp, owner)
}

// Reconcile the running generation with the approved files before repair:
// a vhost removed without a reload can still have active handlers.
func (d systemCover) refreshWeb(ctx context.Context, port int, stamp, owner string) error {
	before := d.s.coverSnapshot(ctx, port)
	state, key := before.state(port)
	if state != "ready" || key != stamp || before.owners[port] != owner || !coverLocked() {
		return errCoverChanged
	}
	pid, err := strconv.Atoi(before.w.pid)
	if err != nil {
		return errCoverChanged
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return errCoverChanged
	}
	defer unix.Close(fd)
	if _, ok := d.s.coverReload(ctx, fd, port, before, before.coverLayout, false); !ok {
		return errCoverManual
	}
	return nil
}

func (d systemCover) updateRules(ctx context.Context, port int, enable bool, stamp, owner string) error {
	if d.conflict(port) {
		return errCoverChanged
	}
	return d.s.applyCoverUFW(ctx, port, enable, stamp, owner)
}
