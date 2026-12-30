package securityapi

import (
	"context"
	"errors"
	"slices"
	"strconv"
)

// Recheck the live jail just before sshd can expose the new listener, even
// when UFW is still off. At this stage only port 22 should be listening.
func CheckSSHBeforeListen(ctx context.Context, port int, peer string) error {
	s := inspectMasterAt(ctx, "22", "", "")
	if ctx.Err() != nil || !s.report.Listener || s.report.Fallback || s.report.SocketUnverified || !s.report.protectsPair(port, peer) {
		return errors.New("перед запуском SSH не подтверждена защита обоих портов Fail2ban")
	}
	return nil
}

// CheckSSHChange is stricter than checking whether the sshd service is running.
// A jail with no bans may legitimately defer creating its nft sets. In that case
// only the action is confirmed, not the execution of a ban.
func CheckSSHChange(ctx context.Context, port int, peer string) error {
	s := inspectMasterAt(ctx, strconv.Itoa(port), "", "")
	if ctx.Err() != nil || !s.report.allowsSSHChange(port, peer) {
		return errors.New("не подтверждены оба порта SSH, действие Fail2ban или доступ адреса управления")
	}
	return nil
}

func (r masterReport) allowsSSHChange(port int, peer string) bool {
	return r.Listener && r.Fallback && !r.SocketUnverified && r.protectsPair(port, peer)
}

func (r masterReport) protectsPair(port int, peer string) bool {
	s := r.state(port, false)
	if port <= 0 || port == 22 || !s.Running || !s.Enabled || !s.PortMatch ||
		!r.actionState(22).PortMatch || len(s.Actions) != 1 || slices.Contains(s.Banned, peer) || !s.matchesBans(r.Members) {
		return false
	}
	return r.NFT == "verified" && s.Protected || r.NFT == "pending" && s.RepairBlock == "f2b_pending" && s.CurrentlyBanned == 0
}
