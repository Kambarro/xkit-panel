package nodesapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"go4.org/netipx"
)

type securityOutput struct{ data bytes.Buffer }

func (b *securityOutput) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 1<<20 {
		return 0, errors.New("слишком большой ответ ноды")
	}
	return b.data.Write(p)
}

func (a *API) CheckNodeSecurity(ctx context.Context, n store.Node) (securityapi.NodeSecurity, error) {
	result := securityapi.NodeSecurity{Node: n.ID, UFW: securityapi.NodeFirewall{RepairBlock: "ufw_ssh"}}
	ip, err := netip.ParseAddr(n.Host)
	if n.ID == "" || n.SSHPort < 1 || n.SSHPort > 65535 || (err != nil || ip.Zone() != "") && !camoDomainOK(n.Host) {
		return result, errors.New("не подтверждены параметры SSH ноды")
	}
	cmd := nodeCommand(ctx, n.Host, n.SSHPort, "", securityapi.NodeSecurityScript(n.SSHPort))
	cmd.WaitDelay = 250 * time.Millisecond
	var out securityOutput
	cmd.Stdout = &out
	var snapshot struct {
		securityapi.Fail2banSnapshot
		Connection, Inventory, UFW string
	}
	if cmd.Run() != nil || json.Unmarshal(out.data.Bytes(), &snapshot) != nil || ctx.Err() != nil {
		return result, errors.New("не удалось проверить защиту ноды: проверьте SSH и права доступа")
	}
	src, dst := installationPeers(snapshot.Connection)
	fields := strings.Split(snapshot.Connection, " ")
	if src == "" || len(fields) != 4 || fields[3] != strconv.Itoa(n.SSHPort) {
		return result, errors.New("не подтверждён SSH_CONNECTION ноды")
	}
	result.Fail2banState = snapshot.Check(n.SSHPort)
	raw := snapshot.Connection + "\n" + snapshot.Inventory
	result.UFW = nodeFirewall(snapshot.UFW, n, raw, src, dst, routeSource)
	if result.UFW.Repairable {
		current, _, e := a.ufwIdentity(ctx, n.ID)
		result.UFW.Repairable = e == nil && current.host == n.Host && current.ssh == n.SSHPort && current.port == n.Port && current.transport == n.Tunnel
		if !result.UFW.Repairable {
			result.UFW.RepairBlock = "ufw_tunnel"
		}
	}
	return result, nil
}

func nodeFirewall(status string, n store.Node, raw, peer string, dst netip.Addr, source func(netip.Addr) (netip.Addr, error)) securityapi.NodeFirewall {
	first, body, _ := strings.Cut(status, "\n")
	if first == "Status: inactive" {
		return securityapi.NodeFirewall{RepairBlock: "ufw_unavailable", Detail: "UFW выключен"}
	}
	if first != "Status: active" {
		return securityapi.NodeFirewall{RepairBlock: "ufw_unavailable", Detail: "UFW недоступен: проверьте установку и права"}
	}
	v4, v6, known := nodeIPs(raw)
	target := ufwTarget(n)
	var only4 bool
	if target && known {
		known, only4 = ufwInventory(raw, dst)
	}
	if dst.Is4() {
		v4 = dst
	} else {
		v6 = dst
	}
	fw := securityapi.NodeFirewall{Active: true, OK: known}
	var details []string
	block := func(reason string) {
		fw.OK = false
		if fw.RepairBlock == "" {
			fw.RepairBlock = reason
		}
	}
	lines := strings.Split(body, "\n")
	if !slices.ContainsFunc(lines, ufwPolicy.MatchString) {
		block("ufw_policy")
		details = append(details, "политика по умолчанию не подтверждена")
	}
	if !known {
		block("ufw_inventory")
		details = append(details, "инвентарь IP недоступен")
	}
	proto := tunnel.Transport(n.Tunnel).PortProtocol()
	switch n.Tunnel {
	case "hy2":
		proto = "udp"
	case "tcp", "reality", "ws", "xhttp", "grpc":
		proto = "tcp"
	}
	if proto == "" || n.Port < 1 || n.Port > 65535 {
		block("ufw_unsupported")
		details = append(details, "неизвестен порт или протокол транспорта")
	}
	var after []string
	if fw.OK && target {
		var reason string
		after, reason = ufwCandidate(lines, v4, v6, only4)
		if reason != "" {
			block(reason)
			switch reason {
			case "ufw_inventory":
				details = append(details, "Не подтверждён единственный IPv4-адрес ноды")
			case "ufw_ipv6":
				details = append(details, "IPv6: проверьте правила UDP 443")
			case "ufw_scope":
				details = append(details, "Не подтверждён доступ к UDP 443 только от мастера")
			default:
				details = append(details, "Не подтверждены политика или правила UFW")
			}
		}
	}
	for _, ip := range []netip.Addr{v4, v6} {
		if !ip.IsValid() {
			continue
		}
		family := "IPv4"
		if ip.Is6() {
			family = "IPv6"
		}
		check := func(name string, port int, protocol, from string) {
			// Публичным может быть общий HTTPS на 443/tcp, но не отдельный транспорт.
			public := name == "SSH" || port == 443 && protocol == "tcp"
			state := nodeRule(lines, ip, from, port, protocol, from != "" && !public)
			if state != "ALLOW" && !(state == "ALLOW (общий)" && public) {
				fw.OK = false
				switch name {
				case "SSH":
					block("ufw_ssh")
				case "HTTP", "HTTPS":
					block("ufw_web")
				case "транспорт":
					if target && state != "ALLOW (общий)" {
						block("ufw_tunnel")
					}
				}
			}
			details = append(details, fmt.Sprintf("%s %s %d/%s: %s", family, name, port, protocol, state))
		}
		check("HTTP", 80, "tcp", "")
		check("HTTPS", 443, "tcp", "")
		from := peer
		if ip == dst {
			check("SSH", n.SSHPort, "tcp", peer)
		} else {
			path := makePath(ip, known, true, source)
			if path.State != "ready" {
				block("ufw_route")
				details = append(details, family+" транспорт: не подтверждён адрес мастера")
				continue
			}
			from = path.Master
		}
		if proto != "" && n.Port >= 1 && n.Port <= 65535 {
			check("транспорт", n.Port, proto, from)
			if target && !exactUFWAllow(lines, ip, from) || after != nil && nodeRule(after, ip, from, n.Port, proto, true) != "ALLOW" {
				block("ufw_scope")
			}
		}
	}
	if !fw.OK && fw.RepairBlock == "" {
		switch {
		case !target:
			fw.RepairBlock = "ufw_unsupported"
		case after == nil:
			fw.RepairBlock = "ufw_rules"
		default:
			fw.Repairable = true
		}
	}
	fw.Detail = strings.Join(details, "; ")
	return fw
}

// Веб проверяем для всех, SSH и транспорт — от адреса мастера к локальному адресу ноды после DNAT.
func nodeRule(lines []string, dst netip.Addr, src string, port int, proto string, exclusive bool) string {
	srcIP, _ := netip.ParseAddr(src)
	state := "нет ALLOW IN"
	var allowed netipx.IPSetBuilder
	for index := range lines {
		// Для отдельного транспорта считаем все доступные источники с конца:
		// более раннее правило переопределяет решение для своей подсети.
		if exclusive {
			index = len(lines) - 1 - index
		}
		text, _, _ := strings.Cut(lines[index], "#")
		fields := strings.Fields(text)
		if ufwIPv6(fields) != dst.Is6() {
			continue
		}
		fields = slices.DeleteFunc(fields, func(s string) bool { return s == "(v6)" })
		i := slices.Index(fields, "IN")
		if i < 2 || len(fields) <= i+1 {
			continue
		}
		action := fields[i-1]
		target := fields[:i-1]
		from := fields[i+1:]
		if !exclusive && src != "" && !rulePrefix(from[0], dst).Contains(srcIP) {
			continue
		}
		addr, _, _ := strings.Cut(target[0], "/")
		if _, err := netip.ParseAddr(addr); err == nil || target[0] == "Anywhere" {
			if !rulePrefix(target[0], dst).Contains(dst) {
				continue
			}
			target = target[1:]
		}
		if len(target) > 0 {
			match, known := portCovered(target[0], port, proto)
			if !known && (exclusive || action != "ALLOW") {
				return "не подтверждено: профиль или интерфейс"
			}
			if !match {
				continue
			}
		}
		if (exclusive || action != "ALLOW") && (len(target) > 1 || len(from) > 1) {
			return "не подтверждено: дополнительное условие"
		}
		if exclusive {
			prefix := rulePrefix(from[0], dst)
			if !prefix.IsValid() || prefix.Addr().Is6() != dst.Is6() {
				return "не подтверждено: источник"
			}
			switch action {
			case "ALLOW", "LIMIT": // LIMIT тоже допускает подключения с других адресов.
				allowed.AddPrefix(prefix)
			case "DENY", "REJECT":
				allowed.RemovePrefix(prefix)
			default:
				return "неизвестное действие"
			}
			// ALLOW без порта учитываем как лишний доступ, но не как правило транспорта.
			if prefix.Contains(srcIP) && (action != "ALLOW" || len(target) == 1) {
				state = action
			}
			continue
		}
		switch action {
		case "DENY", "REJECT", "LIMIT":
			return action
		case "ALLOW":
			if len(target) != 1 || len(from) != 1 {
				continue
			}
			if from[0] == "Anywhere" {
				if src != "" {
					return "ALLOW (общий)"
				}
				return "ALLOW"
			}
			if src != "" {
				return "ALLOW"
			}
		default:
			return "неизвестное действие"
		}
	}
	if exclusive && state == "ALLOW" {
		allowed.Remove(srcIP)
		extra, err := allowed.IPSet()
		if err != nil || len(extra.Ranges()) != 0 {
			return "ALLOW (общий)"
		}
	}
	return state
}

func rulePrefix(spec string, dst netip.Addr) netip.Prefix {
	if spec == "Anywhere" {
		return netip.PrefixFrom(dst, 0).Masked()
	}
	if addr, err := netip.ParseAddr(spec); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen())
	}
	prefix, _ := netip.ParsePrefix(spec)
	return prefix.Masked()
}

func portCovered(spec string, port int, proto string) (match, known bool) {
	ports, p, ok := strings.Cut(spec, "/")
	if ok && p != proto {
		return false, p == "tcp" || p == "udp"
	}
	if spec == "OpenSSH" {
		return port == 22 && proto == "tcp", true
	}
	for _, s := range strings.Split(ports, ",") {
		lo, hi, span := strings.Cut(s, ":")
		if !span {
			hi = lo
		}
		a, e := strconv.ParseUint(lo, 10, 16)
		b, f := strconv.ParseUint(hi, 10, 16)
		if e != nil || f != nil || a == 0 || b < a {
			return false, false
		}
		match = match || int(a) <= port && port <= int(b)
	}
	return match, true
}
