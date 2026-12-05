package api

// node_tls.go — выпуск TLS-сертификата ноды по SSH. Скрипты и проверки —
// в internal/nodesapi (шаг 2.7).

import (
	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

func ensureNodeTLSCert(domain string, sshCmd func(string) (string, error)) error {
	return nodesapi.EnsureTLSCert(domain, sshCmd)
}


func nodeTLSCertScript(domain string) string { return nodesapi.TLSCertScript(domain) }
