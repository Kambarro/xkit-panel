package securityapi

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var (
	sshOwner      = regexp.MustCompile(`\("sshd(?:-session)?",pid=[1-9][0-9]*,fd=[0-9]+\)`)
	onlySSHJail   = regexp.MustCompile(`(?m)^[\t |\x60-]*Jail list:[\t ]*sshd[\t ]*$`)
	currentCount  = regexp.MustCompile(`(?m)^[\t |\x60-]*Currently banned:[\t ]*([0-9]+)[\t ]*$`)
	errManagement = errors.New("не подтверждены адреса управления и текущая SSH-сессия")
	errMasterIP   = errors.New("не удалось подтвердить адрес мастера или его присутствие в списке управления")
	errBanList    = errors.New("не удалось сверить действующие баны sshd")
)

// Сверяем SSH_CONNECTION с живым соединением: окружение может остаться от tmux.
func managementPeers(ctx context.Context, extra []string) (string, map[netip.Addr]bool, error) {
	session := strings.Fields(os.Getenv("SSH_CONNECTION"))
	if len(session) != 4 || len(extra) == 0 {
		return "", nil, errManagement
	}
	peers := map[netip.Addr]bool{}
	for _, raw := range extra {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
			return "", nil, errManagement
		}
		peers[ip.Unmap()] = true
	}
	out, err := exec.CommandContext(ctx, "ss", "-Htnp", "state", "established").Output()
	if err != nil {
		return "", nil, errManagement
	}
	confirmed := false
	for _, line := range strings.Split(string(out), "\n") {
		if !sshOwner.MatchString(line) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return "", nil, errManagement
		}
		local, e1 := netip.ParseAddrPort(fields[2])
		remote, e2 := netip.ParseAddrPort(fields[3])
		if e1 != nil || e2 != nil {
			return "", nil, errManagement
		}
		peer := remote.Addr().Unmap()
		peers[peer] = true
		if peer.IsGlobalUnicast() && peer.String() == session[0] && fmt.Sprint(remote.Port()) == session[1] && local.Addr().Unmap().String() == session[2] && fmt.Sprint(local.Port()) == session[3] {
			confirmed = true
		}
	}
	if !confirmed {
		return "", nil, errManagement
	}
	return session[3], peers, nil
}

// На ноде мастер может сейчас не иметь открытой сессии. Проверяем его адрес
// по штатному drop-in, текущему ignoreip и явному списку администратора.
func checkRecoveryHost(ctx context.Context, port string, extra []string) error {
	path := masterFail2banDir + "/jail.d/xkit-node-sshd.local"
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && masterPortFile() == port {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return errMasterIP
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(raw), "# XKIT node\n[sshd]\n") || strings.Count(string(raw), "ignoreip") != 1 {
		return errMasterIP
	}
	_, value, ok := strings.Cut(string(raw), "\nport = "+port+"\nignoreip = 127.0.0.1/8 ::1 ")
	master, err := netip.ParseAddr(strings.TrimSpace(value))
	if !ok || err != nil || master.Zone() != "" || !slices.ContainsFunc(extra, func(ip string) bool {
		addr, err := netip.ParseAddr(ip)
		return err == nil && addr.Unmap() == master.Unmap()
	}) {
		return errMasterIP
	}
	ignored, err := exec.CommandContext(ctx, "fail2ban-client", "get", "sshd", "ignoreip").Output()
	if err != nil {
		return errMasterIP
	}
	for _, line := range strings.Split(string(ignored), "\n") {
		addr, err := netip.ParseAddr(strings.TrimLeft(line, " \t|`-"))
		if err == nil && addr.Unmap() == master.Unmap() {
			return nil
		}
	}
	return errMasterIP
}

// Установка nft затрагивает все использующие его действия, не только текущий порт.
func recoverySnapshot(ctx context.Context, extra []string) (masterInspection, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	port, peers, err := managementPeers(ctx, extra)
	if err != nil {
		return masterInspection{}, err
	}
	if err := checkRecoveryHost(ctx, port, extra); err != nil {
		return masterInspection{}, err
	}
	s := inspectMasterAt(ctx, port, "", "")
	if !s.report.Listener || s.report.SocketUnverified || !s.Enabled || !s.Running || len(s.Actions) != 1 || s.report.NFTAction == "" || !s.PortMatch || (s.report.Fallback && !s.report.actionState(22).PortMatch) {
		return s, errors.New("не подтверждены SSH-порт, резервный вход или действие nftables jail sshd")
	}
	status, err := exec.CommandContext(ctx, "fail2ban-client", "status").Output()
	if err != nil || !onlySSHJail.Match(status) {
		return s, errors.New("не подтверждён единственный jail sshd; требуется ручная проверка")
	}
	raw, err := exec.CommandContext(ctx, "fail2ban-client", "get", "sshd", "banip").Output()
	count := currentCount.FindAllStringSubmatch(s.report.Status, -1)
	if err != nil || len(count) != 1 || count[0][1] != fmt.Sprint(len(s.Banned)) {
		return s, errBanList
	}
	var bans []string
	for _, rawIP := range strings.Fields(string(raw)) {
		ip, e := netip.ParseAddr(rawIP)
		if e != nil || ip.Zone() != "" {
			return s, errBanList
		}
		if peers[ip.Unmap()] {
			return s, errors.New("адрес управления находится под баном; проверьте доступ через консоль провайдера")
		}
		bans = append(bans, ip.String())
	}
	slices.Sort(s.Banned)
	slices.Sort(bans)
	if !slices.Equal(s.Banned, bans) {
		return s, errBanList
	}
	return s, nil
}

// RepairFail2banNFT запускается только по SSH. Пакет не переигрывает прежние баны.
func RepairFail2banNFT(ctx context.Context, addresses []string) error {
	lock, err := os.Open(masterFail2banDir + "/jail.d")
	if err != nil {
		return errors.New("не найден каталог jail.d")
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("настройка Fail2ban уже идёт")
	}
	before, err := recoverySnapshot(ctx, addresses)
	if err != nil {
		return err
	}
	if before.RepairBlock != "f2b_nft_missing" {
		return errors.New("отсутствие nft не подтверждено; запустите Доктор")
	}
	if err := EnsureFail2banNFT(ctx); err != nil {
		return err
	}
	after, err := recoverySnapshot(ctx, addresses)
	if err != nil {
		return fmt.Errorf("nft установлен, защита не подтверждена: %w", err)
	}
	if !slices.Equal(before.Actions, after.Actions) || before.report.Fallback != after.report.Fallback || !slices.Equal(before.report.SocketIDs, after.report.SocketIDs) || !slices.Equal(before.Banned, after.Banned) {
		return errors.New("nft установлен, но состояние SSH или банов изменилось. Повторите проверку в Докторе")
	}
	if !after.Protected || after.report.NFT != "verified" {
		return fmt.Errorf("nft установлен, защита не подтверждена: %s", after.Detail)
	}
	return nil
}
