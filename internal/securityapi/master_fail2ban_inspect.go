package securityapi

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
)

//go:embed fail2ban_nft_inspect.py
var inspectNFTPython string

//go:embed master_fail2ban_inspect.py
var inspectMasterPython string

//go:embed master_fail2ban_nft.py
var masterNFTPython string

type masterReport struct {
	Fail2banSnapshot
	Target           json.RawMessage   `json:"target"`
	Policy           map[string]string `json:"policy"`
	Listener         bool              `json:"listener"`
	SocketUnverified bool              `json:"socket_unverified"`
	SocketIDs        []string          `json:"socket_ids"`
	Fallback         bool              `json:"fallback"`
}

type masterInspection struct {
	Fail2banState
	report masterReport
}

func (s Fail2banState) matchesNFTAction(name string) bool {
	var native string
	for _, a := range s.Actions {
		if a.TCP && (a.Name == "nftables" || a.Name == "nftables-multiport") {
			if native != "" {
				return false
			}
			native = a.Name
		}
	}
	return native != "" && native == name
}

func (s Fail2banState) matchesBans(members []string) bool {
	if s.CurrentlyBanned != len(s.Banned) || len(s.Banned) != len(members) {
		return false
	}
	// Адреса jail уже нормализованы; каждому должен соответствовать ровно один элемент nft.
	active := make(map[string]struct{}, len(s.Banned))
	for _, ip := range s.Banned {
		active[ip] = struct{}{}
	}
	if len(active) != len(s.Banned) {
		return false
	}
	for _, ip := range members {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return false
		}
		delete(active, addr.String())
	}
	return len(active) == 0
}

func (r masterReport) state(port int, strict bool) Fail2banState {
	s := r.actionState(port)
	// Не предлагать установку при таймауте или ошибке D-Bus.
	if r.ServiceUnknown {
		s.Protected = false
		s.RepairBlock = "f2b_check"
		s.Detail = "Не удалось определить состояние службы Fail2ban"
		return s
	}
	if !s.ServiceActive {
		return s
	}
	block := func(code, detail string) Fail2banState {
		if !s.Protected && s.Detail != "" {
			detail += "; " + s.Detail
		}
		s.Protected, s.RepairBlock, s.Detail = false, code, detail
		return s
	}
	switch {
	case r.NFT == "missing":
		return block("f2b_nft_missing", "nft не найден: не удалось проверить защиту SSH в nftables")
	case !s.Enabled || !s.JailActive || len(s.Actions) == 0:
		s.RepairBlock = "f2b_jail"
		return s
	case port == 0:
		s.RepairBlock = "ssh_port"
		return s
	case r.NFT == "":
		return block("f2b_policy", "Действие nftables для sshd не подтверждено")
	case r.NFT == "bans":
		if r.BanFamily == "" {
			return block("f2b_bans", "Не удалось сверить список банов sshd")
		}
		return block("f2b_bans", r.BanFamily+": баны sshd не совпадают с наборами nftables")
	case r.NFT == "failed":
		return block("f2b_action_failed", "В журнале Fail2ban подтверждена ошибка действия nftables для активного бана sshd")
	case r.NFT == "absent":
		return block("f2b_nft_absent", "В jail sshd есть активные баны, но правил sshd в nftables нет")
	case r.NFT == "drift":
		return block("f2b_port", "TCP-порты правила nftables и действия sshd не совпадают")
	case !s.matchesNFTAction(r.NFTAction) || r.NFT != "verified" && r.NFT != "pending":
		return block("f2b_nft", "Правила nftables для действия sshd не подтверждены")
	case strict && r.SocketUnverified:
		return block("ssh_socket", "Не подтверждён сокет sshd")
	case strict && !r.Listener:
		return block("ssh_listener", fmt.Sprintf("Не подтверждён слушатель sshd на SSH %d/TCP", port))
	case s.RepairBlock == "f2b_bans":
		return s
	}
	if !s.matchesBans(r.Members) {
		return block("f2b_bans", "Не удалось сверить список банов sshd")
	}
	if !s.PortMatch {
		switch {
		case strict && len(r.Policy) > 0:
			s.Repairable = true
		case strict && (len(s.Actions) != 1 || s.Actions[0].Port == "22" || s.Actions[0].Port == "ssh"):
			s.RepairBlock = "f2b_policy"
		default:
			s.RepairBlock = "f2b_port"
		}
	} else if strict && r.Fallback && !r.actionState(22).PortMatch {
		return block("f2b_port", fmt.Sprintf("SSH %d/TCP: действие не защищает резервный 22/TCP", port))
	}
	if r.NFT == "pending" {
		code := s.RepairBlock
		if s.PortMatch {
			code = "f2b_pending"
		}
		return block(code, fmt.Sprintf("SSH %d/TCP: до первого бана правило nftables не создано (on-demand); проверено только действие", port))
	}
	return s
}
