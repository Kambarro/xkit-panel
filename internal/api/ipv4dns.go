package api

// IPv4-only резолв (аудит #8 мастер / #10 ноды). УРОК (фикс-паттерн v9.1.6):
// на серверах нет глобального IPv6, а системный DNS отдаёт AAAA первым →
// freedom пытается IPv6 → таймауты, geo-правила не срабатывают. Фикс:
// dns.queryStrategy=UseIPv4 + публичные резолверы + freedom.domainStrategy=UseIPv4.

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"strings"

	"github.com/kambarro/xkit-panel/internal/balancer"
)

// ipv4OnlyDNS — dns-секция xray: только A-записи, резолверы 1.1.1.1/8.8.8.8.
func ipv4OnlyDNS() map[string]any {
	return map[string]any{
		"servers":       []any{"1.1.1.1", "8.8.8.8"},
		"queryStrategy": "UseIPv4",
	}
}

// masterConfigPath — путь config.json мастера (var для подмены в тестах).
var masterConfigPath = "/usr/local/etc/xray/config.json"

// ensureMasterIPv4DNS — доставляет фикс #8 на СУЩЕСТВУЮЩИЙ мастер (install.sh
// чинит только новые установки; self-update/рестарт панели лечит старые).
// Идемпотентно: трогает только dns-секцию и freedom-outbounds, остальные поля
// (включая неизвестные) сохраняет. Возвращает true если файл изменён.
// Персист в config.json — применяется при следующем рестарте xray (dns/freedom
// не имеют горячего gRPC-API); вызывается при старте панели и в RestoreInbounds.
func ensureMasterIPv4DNS(path string) (bool, error) {
	// R-06: тот же masterConfigMu, что у rewriteMasterOutbound и
	// applyRoutingRules. Без него read-modify-write затирает параллельную
	// правку outbound'ов (потеря правила/ноды при гонке).
	balancer.LockMasterConfig()
	defer balancer.UnlockMasterConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var cfg map[string]any
	if jsonv2.Unmarshal(data, &cfg) != nil || cfg == nil {
		return false, errors.New("неоднозначная конфигурация Xray")
	}
	// Existing DNS (including owner-defined DNS) and its freedom strategy are
	// changed only by the explicit DNS transaction, never by startup repair.
	for k, v := range cfg {
		if strings.EqualFold(k, "dns") && (k != "dns" || v != nil) {
			return false, nil
		}
	}
	cfg["dns"] = ipv4OnlyDNS()
	if obs, ok := cfg["outbounds"].([]any); ok {
		for _, o := range obs {
			om, ok := o.(map[string]any)
			if !ok || om["protocol"] != "freedom" {
				continue
			}
			st, _ := om["settings"].(map[string]any)
			if st == nil {
				st = map[string]any{}
			}
			if st["domainStrategy"] != "UseIPv4" {
				st["domainStrategy"] = "UseIPv4"
				om["settings"] = st
			}
		}
	}
	out := marshalJSONIndentLogged(cfg)
	// ЕДИНАЯ атомарная запись config.json мастера (temp→fsync→rename).
	if err := writeMasterConfigAtomicWithPath(path, out); err != nil {
		return false, err
	}
	return true, nil
}
