package api

// node_ssh.go — SSH-порт ноды и скрипт UFW. Логика — в internal/nodesapi (шаг 2.7).

import (
	"github.com/kambarro/xkit-panel/internal/nodesapi"
)


func nodeFirewallScript(sshPort, tunnelPort int, tunnelProto string) string {
	return nodesapi.FirewallScript(sshPort, tunnelPort, tunnelProto)
}

// parseNodeHostSSHPort отделяет SSH-порт от адреса, не путая его с последним hextet IPv6.
func parseNodeHostSSHPort(raw string) (string, int, error) { return nodesapi.ParseHostSSHPort(raw) }
