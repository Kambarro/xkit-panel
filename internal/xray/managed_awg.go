package xray

import "net/netip"

// ManagedAWGVerifiedSource is bound by the bridge on its loopback relay only
// after checking that the TLS/QUIC server name resolves to the original IP.
var ManagedAWGVerifiedSource = netip.MustParseAddr("127.0.0.2")

// ManagedAWGSOCKSInbound builds the hot, authenticated loopback listener.
func ManagedAWGSOCKSInbound(upstream netip.AddrPort, password string, users []string) map[string]any {
	accounts := make([]map[string]string, 0, len(users))
	for _, user := range users {
		accounts = append(accounts, map[string]string{"user": user, "pass": password})
	}
	if len(accounts) == 0 {
		accounts = append(accounts, map[string]string{"user": "!xkit-no-active-peers!", "pass": password})
	}
	return map[string]any{
		"tag": ManagedAWGInboundTag, "listen": upstream.Addr().String(), "port": upstream.Port(), "protocol": "socks",
		"sniffing": map[string]any{"enabled": true, "routeOnly": true, "destOverride": []string{"tls", "quic"}},
		"settings": map[string]any{"auth": "password", "accounts": accounts, "udp": true, "ip": upstream.Addr().String()},
	}
}
