package nodesapi

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// Reuse the installer policy for explicit transport changes. Never substitute
// an unrestricted rule when the source address cannot be determined.
func (a *API) EnsureTunnelAccess(id, host string, port int, tr tunnel.Transport) error {
	if tr == "awg" {
		_, err := a.AWGEnsureTunnelAccess(id, host, port)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	raw, err := a.nodeSSHCommand(ctx, host, nodeInventory).Output()
	if err == nil {
		script := installationAccess(string(raw), installationPaths(string(raw), host, routeSource), port, tr)
		if script != "" {
			if _, err = a.SSHContext(ctx, host, script); err == nil {
				return nil
			}
		}
	}
	err = fmt.Errorf("не подтверждён доступ мастера к порту %d/%s: проверьте SSH, iproute2 и правила UFW", port, tr.PortProtocol())
	a.Store.AddEvent("node_tunnel", "error", err.Error(), fmt.Sprintf(`{"node":%q}`, id))
	return err
}

// AWGTarget keeps management and UDP on the same host for one transaction.
type AWGTarget struct {
	IP    netip.Addr
	port  int
	alias string
}

func (p AWGTarget) Run(remote string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	out, err := nodeCommand(ctx, p.IP.String(), p.port, p.alias, remote).CombinedOutput()
	return string(out), err
}
func (a *API) AWGEnsureTunnelAccess(id, host string, port int) (AWGTarget, error) {
	return a.pinAWG(id, host, port, net.DefaultResolver.LookupNetIP)
}

// AWGEnsureTunnelAccessAt restricts a running peer's MTU change to its registered address.
func (a *API) AWGEnsureTunnelAccessAt(id, host string, endpoint netip.AddrPort) (AWGTarget, error) {
	if !endpoint.IsValid() || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" {
		return AWGTarget{}, fmt.Errorf("неверный адрес AWG")
	}
	return a.pinAWGAt(id, host, int(endpoint.Port()), endpoint.Addr().Unmap(), net.DefaultResolver.LookupNetIP)
}

func (a *API) pinAWG(id, host string, port int, resolve func(context.Context, string, string) ([]netip.Addr, error)) (AWGTarget, error) {
	return a.pinAWGAt(id, host, port, netip.Addr{}, resolve)
}

func (a *API) pinAWGAt(id, host string, port int, required netip.Addr, resolve func(context.Context, string, string) ([]netip.Addr, error)) (AWGTarget, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var sshPort int
	if err := a.Store.DB().QueryRowContext(ctx, `SELECT ssh_port FROM nodes WHERE id=? AND host=?`, id, host).Scan(&sshPort); err != nil || sshPort < 1 || sshPort > 65535 {
		return AWGTarget{}, fmt.Errorf("не подтверждены параметры SSH ноды")
	}
	alias := nodeHostAlias(host, sshPort)
	ip, err := netip.ParseAddr(host)
	ips := []netip.Addr{ip}
	if err != nil {
		ips, err = resolve(ctx, "ip", host)
		if err != nil {
			return AWGTarget{}, fmt.Errorf("не удалось определить адрес ноды")
		}
	}
	if required.IsValid() {
		if !slices.ContainsFunc(ips, func(ip netip.Addr) bool { return ip.Unmap() == required }) {
			return AWGTarget{}, fmt.Errorf("текущий адрес AWG не соответствует адресу ноды")
		}
		ips = []netip.Addr{required}
	}
	for _, addr := range ips {
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.Zone() != "" {
			continue
		}
		raw, e := nodeCommand(ctx, addr.String(), sshPort, alias, nodeInventory).Output()
		if e != nil {
			continue
		}
		// Once an authenticated inventory succeeds, never retry a write on a different IP.
		target := AWGTarget{IP: addr, port: sshPort, alias: alias}
		_, dst := installationPeers(string(raw))
		paths := installationPaths(string(raw), addr.String(), routeSource)
		if !dst.IsValid() || dst != addr && !(dst.Is4() && dst.IsPrivate() && addr.Is4()) || awgDestination(ctx, addr.String(), dst, paths, resolve) != addr {
			break
		}
		if required.Is4() {
			paths.IPv6 = AddressPath{}
		} else if required.Is6() {
			paths.IPv4 = AddressPath{}
		}
		script := installationAccess(string(raw), paths, port, "awg")
		if script == "" {
			break
		}
		if err = nodeCommand(ctx, addr.String(), sshPort, alias, script).Run(); err == nil {
			return target, nil
		}
		break
	}
	return AWGTarget{}, fmt.Errorf("не подтверждён доступ мастера к порту %d/udp: проверьте SSH и UFW", port)
}

// Prefer the actual SSH destination over DNS ordering. For IPv4 DNAT the
// external address may differ; never guess between several A records.
func awgDestination(ctx context.Context, host string, dst netip.Addr, paths NodePaths, lookup func(context.Context, string, string) ([]netip.Addr, error)) netip.Addr {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ip = dst
		if dst.Is4() && dst.IsPrivate() {
			ips, err := lookup(ctx, "ip4", host)
			if err != nil || len(ips) != 1 || !ips[0].Unmap().Is4() {
				return netip.Addr{}
			}
			ip = ips[0]
		}
	}
	ip = ip.Unmap()
	if publicV6(ip) && paths.IPv6.State == "ready" && paths.IPv6.Node == ip.String() {
		return ip
	}
	if ip.Is4() && ip.IsGlobalUnicast() && paths.IPv4.State == "ready" && (paths.IPv4.Node == ip.String() || dst.Is4() && dst.IsPrivate()) {
		return ip
	}
	return netip.Addr{}
}

// В UFW нужен локальный адрес после DNAT, а не внешний адрес подключения.
func installationAccess(raw string, paths NodePaths, port int, tr tunnel.Transport) string {
	_, dst := installationPeers(raw)
	if dst.Is4() {
		paths.IPv4.Node = dst.String()
	} else if dst.Is6() && (paths.IPv6.Node != dst.String() || paths.IPv6.State != "ready") {
		return ""
	}
	return ScopedTunnelScript(paths, port, tr)
}

// Используем уже авторизованное SSH-соединение установки (в том числе с
// нестандартным ключом). Как и в discoverPaths, UDP connect не шлёт пакетов.
func installationPaths(raw, host string, source func(netip.Addr) (netip.Addr, error)) NodePaths {
	v4, v6, known := nodeIPs(raw)
	peer, dst := installationPeers(raw)
	if dst.Is4() {
		v4 = dst
	}
	ip, _ := netip.ParseAddr(host)
	ip = ip.Unmap()
	if ip.Is4() {
		v4 = ip
	}
	// Never substitute another global address for a specific IPv6 target.
	// A literal data endpoint can differ from the SSH management address.
	if ip.Is6() && ip != v6 {
		_, inventory, _ := strings.Cut(raw, "\n")
		_, v6, _ = nodeIPs(":: 0 " + ip.String() + " 0\n" + inventory)
	}
	if ip.Is6() && v6 != ip || !ip.IsValid() && dst.Is6() && v6 != dst {
		v6 = netip.Addr{}
	}
	paths := NodePaths{IPv4: makePath(v4, v4.IsValid() || known, true, source), IPv6: makePath(v6, known, true, source)}
	// За NAT нода видит фактический IPv4 мастера, не его локальный адрес.
	if peer != "" && dst.Is4() && v4.IsValid() {
		paths.IPv4.Master = peer
		paths.IPv4.State = "ready"
	}
	return paths
}

// ScopedTunnelScript добавляет только отсутствующий доступ с мастера на
// рабочий порт. Не заменяем даже точечный запрет пользователя: ufw allow
// для совпадающего адреса/порта может изменить существующее правило.
func ScopedTunnelScript(paths NodePaths, port int, tr tunnel.Transport) string {
	proto := tr.PortProtocol()
	if port < 1 || port > 65535 || proto == "" {
		return ""
	}
	var rules, pairs strings.Builder
	for _, family := range []string{"ipv4", "ipv6"} {
		path := paths.path(family)
		if path.State != "ready" && path.State != "verified" {
			continue
		}
		src, _ := netip.ParseAddr(path.Master)
		dst, _ := netip.ParseAddr(path.Node)

		if family == "ipv6" {
			if !publicV6(src) || !publicV6(dst) {
				continue
			}
		} else if !src.Is4() || !src.IsGlobalUnicast() || !dst.Is4() || !dst.IsGlobalUnicast() {
			continue
		}
		fmt.Fprintf(&pairs, " %s %s", src, dst)
		fmt.Fprintf(&rules, `if printf '%%s\n' "$missing" | grep -Fxq '%[1]s'; then
  ufw allow proto %[3]s from %[1]s to %[4]s port %[2]d || exit 1
fi
`, src, port, proto, dst)
	}
	if rules.Len() == 0 {
		return ""
	}
	return ufwCheck + fmt.Sprintf(`' %d %s%s
}
missing=$(check) || exit 1
[ -n "$missing" ] || exit 0
`, port, proto, pairs.String()) + rules.String() + `missing=$(check) || exit 1
[ -z "$missing" ]`
}

// Проверяем обе семьи до первой записи и перечитываем результат. Только
// точный ALLOW IN подтверждает доступ. Неясный запрет считаем конфликтом.
const ufwCheck = `export LC_ALL=C
PATH="$PATH:/usr/sbin:/sbin"
command -v ufw >/dev/null 2>&1 || exit 0
check() {
 status=$(ufw status verbose) || return 1
 if [ "$status" = 'Status: inactive' ]; then return 0; fi
 printf '%s\n' "$status" | python3 -I -c '
import ipaddress as ip, re, sys
port, proto = sys.argv[1:3]
if sys.stdin.readline().strip() != "Status: active":
    sys.exit(1)
rules = [line.partition("#")[0] for line in sys.stdin]

def covers(addr, spec):
    return spec == "Anywhere" or ip.ip_address(addr) in ip.ip_network(spec, strict=False)

def ipv6_address(field):
    if ":" not in field:
        return False
    try:
        return ip.ip_network(field, strict=False).version == 6
    except ValueError:
        return False

def conflict(left, right, src, dst):
    if not right:
        return True
    if not covers(src, right[0]):
        return False
    target = left[0]
    if target == "Anywhere" or "." in target or ipv6_address(target):
        if not covers(dst, target):
            return False
        left = left[1:]
    if not left:
        return True
    ports, _, protocol = left[0].partition("/")
    if protocol in ("tcp", "udp") and protocol != proto:
        return False
    if not re.fullmatch(r"[0-9,:]+", ports):
        return True
    for part in ports.split(","):
        low, _, high = part.partition(":")
        if int(low) <= int(port) <= int(high or low):
            return True
    return False

for src, dst in zip(sys.argv[3::2], sys.argv[4::2]):
    found = False
    for line in rules:
        fields = line.replace("(v6)", "").split()
        ipv6 = "(v6)" in line or any(map(ipv6_address, fields))
        if ipv6 != (":" in src):
            continue
        if fields == [dst, port+"/"+proto, "ALLOW", "IN", src]:
            found = True
        for action in ("DENY", "REJECT", "LIMIT"):
            if action not in fields:
                continue
            i = fields.index(action)
            direction = fields[i+1]
            if direction in ("OUT", "FWD"):
                continue
            if direction != "IN" or conflict(fields[:i], fields[i+2:], src, dst):
                sys.exit(1)
    if not found:
        print(src)
`

// systemd Type=simple возвращает управление ещё до привязки сокета.
func workingPortCheck(tr tunnel.Transport, port int) string {
	flag := "t"
	if tr.PortProtocol() == "udp" {
		flag = "u"
	}
	return fmt.Sprintf(`for try in 1 2 3 4 5; do
 if systemctl is-active xray >/dev/null; then
  ss -Hlne%[1]sp 'sport = :%[2]d' 2>/dev/null | awk -v port=%[2]d '
   /"xray"/ && !/ v6only:1([[:space:]]|$)/ {
     if ($4 == "0.0.0.0:" port || $4 == "*:" port) ipv4 = 1
     if (($4 == "*:" port || $4 == "[::]:" port) && / v6only:0([[:space:]]|$)/) dual = 1
   }
   END { if (!dual && !ipv4) exit 1; print (dual ? "dual" : "ipv4") }
  ' && exit 0
 fi
 sleep 1
done
exit 1`, flag, port)
}

func installationPeers(raw string) (string, netip.Addr) {
	line, _, _ := strings.Cut(raw, "\n")
	f := strings.Fields(line)
	if len(f) != 4 {
		return "", netip.Addr{}
	}
	src, _ := netip.ParseAddr(f[0])
	dst, _ := netip.ParseAddr(f[2])
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() || !src.IsGlobalUnicast() || !dst.IsGlobalUnicast() || src.Zone() != "" || dst.Zone() != "" {
		return "", netip.Addr{}
	}
	return src.String(), dst
}

func scpTarget(user, host, remote string) string {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		host = "[" + host + "]"
	}
	return user + "@" + host + ":" + remote
}
