package api

// sniffing.go — включение sniffing на мастер-inbound'ах (vless).
//
// ЗАЧЕМ: без sniffing Xray маршрутизирует только по IP, и доменные правила
// (geosite:category-ru, реклама) фактически не работают. RU-домены, чей IP
// отсутствует в geoip:ru (например, Yandex Telecom 188.72.96.0/19), уходили
// в зарубежную ноду — жалоба владельца 2026-12-08.
//
// routeOnly=true — sniffing используется ТОЛЬКО для выбора правил и НЕ меняет
// destination/подменяет адрес: клиентский трафик идёт туда же, куда шёл.
//
// Применяется при следующем рестарте xray (sniffing — часть inbound, горячего
// gRPC-API нет).

import (
	"encoding/json"
	"os"

	"github.com/kambarro/xkit-panel/internal/balancer"
)

// masterSniffing — единый набор: TLS/HTTP SNI + QUIC; routeOnly.
func masterSniffing() map[string]any {
	return map[string]any{
		"enabled":      true,
		"routeOnly":    true,
		"destOverride": []string{"tls", "quic", "http"},
	}
}

// ensureMasterSniffing добавляет sniffing всем vless-inbound'ам конфига, у которых
// он не включён. Идемпотентно; возвращает true, если файл изменён.
func ensureMasterSniffing(path string) (bool, error) {
	balancer.LockMasterConfig()
	defer balancer.UnlockMasterConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		return false, err
	}
	inbounds, _ := cfg["inbounds"].([]any)
	changed := false
	for _, raw := range inbounds {
		ib, ok := raw.(map[string]any)
		if !ok || ib["protocol"] != "vless" {
			continue
		}
		sn, _ := ib["sniffing"].(map[string]any)
		if enabled, _ := sn["enabled"].(bool); enabled {
			continue
		}
		ib["sniffing"] = masterSniffing()
		changed = true
	}
	if !changed {
		return false, nil
	}
	out := marshalJSONIndentLogged(cfg)
	if err := writeMasterConfigAtomicWithPath(path, out); err != nil {
		return false, err
	}
	return true, nil
}