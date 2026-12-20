package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Snapshot сохраняет порядок правил: первое совпадение важнее последующих.
type Snapshot struct {
	Status string
	rules  []rule
	ipv6   bool
}

type rule struct {
	line, comment, action, ports string
	v6, public                   bool
}

var defaultPolicy = regexp.MustCompile(`^Default: (deny|reject) \(incoming\), allow \(outgoing\)(, (disabled|deny|reject|allow) \(routed\))?$`)

func parse(status string, numbered bool) (Snapshot, error) {
	s := Snapshot{Status: status}
	if !activeStatus(status) {
		return s, errors.New("UFW выключен или состояние неизвестно")
	}
	policy := false
	for _, line := range strings.Split(status, "\n")[1:] {
		line = strings.TrimSpace(line)
		switch {
		case line == "", strings.HasPrefix(line, "Logging:"), strings.HasPrefix(line, "New profiles:"), strings.Join(strings.Fields(line), " ") == "To Action From", strings.Join(strings.Fields(line), " ") == "-- ------ ----":
			continue
		case strings.HasPrefix(line, "Default:"):
			if policy || !defaultPolicy.MatchString(line) {
				return s, errors.New("UFW: нестандартная политика по умолчанию")
			}
			policy = true
			continue
		}
		if numbered {
			index, body, ok := strings.Cut(line, "]")
			if !ok || !strings.HasPrefix(index, "[") || strings.TrimSpace(index[1:]) != strconv.Itoa(len(s.rules)+1) {
				return s, errors.New("UFW: нумерация правил изменилась")
			}
			line = body
		}
		raw, comment, _ := strings.Cut(line, "#")
		r := rule{line: strings.Join(strings.Fields(raw), " "), comment: strings.TrimSpace(comment)}
		f := strings.Fields(raw)
		for _, field := range f {
			ip, _, _ := strings.Cut(field, "/")
			addr, _ := netip.ParseAddr(ip)
			if field == "(v6)" || addr.Is6() {
				r.v6 = true
				s.ipv6 = true
			}
		}
		// В шаблоне публичного v6-правила обе стороны имеют маркер (v6).
		publicV6 := len(f) == 6 && f[1] == "(v6)" && f[5] == "(v6)"
		f = slices.DeleteFunc(f, func(v string) bool { return v == "(v6)" })
		i := slices.IndexFunc(f, func(v string) bool { return v == "ALLOW" || v == "DENY" || v == "REJECT" || v == "LIMIT" })
		if i < 1 || i+2 >= len(f) {
			return s, errors.New("UFW: неизвестный формат правила")
		}
		switch f[i+1] {
		case "IN":
			r.action = f[i]
			r.public = i == 1 && len(f) == 4 && f[3] == "Anywhere" && (!r.v6 || publicV6)
			dst := f[:i]
			ip, _, _ := strings.Cut(dst[0], "/")
			if _, err := netip.ParseAddr(ip); err == nil || dst[0] == "Anywhere" {
				dst = dst[1:]
			}
			if len(dst) > 0 {
				r.ports = dst[0]
			}
		case "OUT", "FWD":
		default:
			return s, errors.New("UFW: неизвестное направление правила")
		}
		s.rules = append(s.rules, r)
	}
	if !policy && !numbered {
		return s, errors.New("UFW: неизвестна политика по умолчанию")
	}
	return s, nil
}

// Неизвестный профиль может пересекать любой порт, но не доказывает доступ.
func overlaps(spec string, port int, proto string) bool {
	ports, transport, _ := strings.Cut(spec, "/")
	if (transport == "tcp" || transport == "udp") && transport != proto {
		return false
	}
	for _, part := range strings.Split(ports, ",") {
		lo, hi, span := strings.Cut(part, ":")
		if !span {
			hi = lo
		}
		a, e1 := strconv.Atoi(lo)
		b, e2 := strconv.Atoi(hi)
		if e1 != nil || e2 != nil || a > b || a < 1 || b > 65535 || a <= port && port <= b {
			return true
		}
	}
	return false
}

func pair(port int, proto string) string { return fmt.Sprintf("%d/%s", port, proto) }

// Check разрешает автоматическое добавление лишь при полном отсутствии ACL
// на эту пару. Повторный ufw allow может заменить комментарий чужого правила.
func (s Snapshot) Check(port int, proto string) (fixable bool, err error) {
	key := pair(port, proto)
	seen := false
	var missing []string
	for _, v6 := range []bool{false, true} {
		if v6 && !s.ipv6 {
			break
		}
		allowed := false
		family := "IPv4"
		if v6 {
			family = "IPv6"
		}
		for _, r := range s.rules {
			if r.v6 != v6 || r.action == "" || !overlaps(r.ports, port, proto) {
				continue
			}
			seen = true
			if r.action != "ALLOW" {
				return false, fmt.Errorf("%s %s: %s", key, family, r.action)
			}
			if r.public && (r.ports == key || r.ports == strconv.Itoa(port)) {
				allowed = true
				break
			}
		}
		if !allowed {
			missing = append(missing, family)
		}
	}
	if len(missing) == 0 {
		return false, nil
	}
	return !seen, fmt.Errorf("%s: нет общего ALLOW IN (%s)", key, strings.Join(missing, ", "))
}

// Audit сверяет весь план до ремонта и после последнего изменения, включая
// оставшиеся управляемые правила отключённых протоколов.
func (s Snapshot) Audit(needed map[int]string, sshPort int) (bool, error) {
	var issues []string
	safe := true
	for p, protocols := range needed {
		for _, proto := range strings.Split(protocols, ",") {
			if s.protected(p, sshPort, proto) {
				issues = append(issues, pair(p, proto)+": зарезервирован для SSH")
				safe = false
				continue
			}
			if fixable, err := s.Check(p, proto); err != nil {
				issues = append(issues, err.Error())
				safe = safe && fixable
			}
		}
	}
	for _, r := range s.rules {
		if s.stale(r, needed, sshPort, true) {
			issues = append(issues, "лишнее правило "+r.ports)
		}
	}
	if len(issues) == 0 {
		return false, nil
	}
	slices.Sort(issues)
	return safe, errors.New(strings.Join(slices.Compact(issues), "; "))
}
