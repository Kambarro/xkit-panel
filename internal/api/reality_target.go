package api

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// normalizeRealityTarget is shared by presets and manual inbound creation.
// A scan supplies an SNI hostname, while Xray requires a host:port destination.
// Keep the hostname separate so it can also become serverNames, not the panel domain.
func normalizeRealityTarget(raw string) (dest, sni string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("REALITY target is empty")
	}
	host, port, splitErr := net.SplitHostPort(raw)
	if splitErr != nil {
		host, port = raw, "443"
		if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
			host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
			if net.ParseIP(host) == nil {
				return "", "", fmt.Errorf("REALITY target has invalid IPv6 syntax")
			}
		} else if strings.ContainsAny(raw, ":[]") && net.ParseIP(raw) == nil {
			return "", "", fmt.Errorf("REALITY target must be a hostname or host:port")
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if len(host) == 0 || len(host) > 253 {
			return "", "", fmt.Errorf("REALITY target has invalid hostname")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", "", fmt.Errorf("REALITY target has invalid hostname")
			}
			for _, ch := range label {
				if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
					return "", "", fmt.Errorf("REALITY target must be a DNS hostname or IP address")
				}
			}
		}
	}
	for _, ch := range port {
		if ch < '0' || ch > '9' {
			return "", "", fmt.Errorf("REALITY target port must be 1..65535")
		}
	}
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if parseErr != nil || n == 0 {
		return "", "", fmt.Errorf("REALITY target port must be 1..65535")
	}
	return net.JoinHostPort(host, strconv.FormatUint(n, 10)), host, nil
}
