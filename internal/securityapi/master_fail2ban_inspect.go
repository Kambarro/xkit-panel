package securityapi

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// Только мастер: проверяем правила той же цепочки и того же набора адресов,
// а не совпадение номера порта в любом месте ruleset.
//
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
	NFT              string            `json:"nft"`
	Members          []string          `json:"members"`
}

type masterInspection struct {
	Fail2banState
	report masterReport
}

func (r masterReport) state(port int, strict bool) Fail2banState {
	s := r.protection(port, strict)
	if !s.ServiceActive || s.Protected || s.Repairable {
		s.RepairBlock = ""
		return s
	}
	switch {
	case !s.Enabled || !s.JailActive || len(s.Actions) == 0:
		s.RepairBlock = "f2b_jail"
	case port == 0 || !strict:
		s.RepairBlock = "ssh_port"
	case r.NFT == "":
		s.RepairBlock = "f2b_policy"
	case r.NFT != "verified" && r.NFT != "pending":
		s.RepairBlock = "f2b_nft"
	case r.SocketUnverified:
		s.RepairBlock = "ssh_socket"
	case !r.Listener:
		s.RepairBlock = "ssh_listener"
	case s.RepairBlock == "f2b_bans":
		return s
	case r.NFT == "pending" && s.PortMatch:
		s.RepairBlock = "f2b_pending"
	default:
		s.RepairBlock = "f2b_policy"
	}
	return s
}

func (r masterReport) protection(port int, strict bool) Fail2banState {
	s := r.Check(port)
	if r.NFT == "" {
		return s
	}
	if strict && (r.NFT == "verified" || r.NFT == "pending") && s.Protected && !r.Listener {
		s.Protected = false
		s.Detail = fmt.Sprintf("Не подтверждён слушатель sshd на SSH %d/TCP", port)
	}
	if strict && r.Fallback && !r.Check(22).PortMatch {
		s.Protected = false
		s.Detail = fmt.Sprintf("SSH %d/TCP: действие не защищает резервный 22/TCP", port)
	}
	s.Repairable = len(r.Policy) > 0 && s.Running && s.Enabled && !s.PortMatch && s.CurrentlyBanned == len(s.Banned)
	if r.NFT == "verified" {
		found := make(map[string]bool, len(r.Members))
		for _, ip := range r.Members {
			found[ip] = true
		}
		for _, ip := range s.Banned {
			if !found[ip] {
				r.NFT = "missing"
			}
		}
		if s.CurrentlyBanned == len(s.Banned) && r.NFT == "verified" {
			return s
		}
		s.RepairBlock = "f2b_bans"
	}
	if !strict && r.NFT == "unavailable" && s.CurrentlyBanned == 0 && len(s.Banned) == 0 {
		s.Detail += "; nft недоступен, проверено только действие"
		return s
	}
	if s.Protected {
		s.Detail = fmt.Sprintf("SSH %d/TCP: ", port)
	} else {
		s.Detail += "; "
	}
	s.Protected = false
	if r.NFT == "pending" && s.CurrentlyBanned == 0 && len(s.Banned) == 0 {
		s.Detail += "до первого бана правило nftables не создано (on-demand); проверено только действие"
		return s
	}
	s.Repairable = false
	s.Detail += "правила nftables для действия sshd не подтверждены"
	if r.NFT == "drift" {
		s.Detail += " (порты не совпадают)"
	}
	return s
}
