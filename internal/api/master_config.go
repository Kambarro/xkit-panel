package api

// Единая точка записи config.json мастера и перестройки outbound ноды.
// УРОК (баг MTU): до консолидации в api было ЧЕТЫРЕ дубля записи config.json и
// сборки outbound ноды — replaceMasterOutbound (tmp+rename, без fsync),
// addMasterOutbound (shell heredoc `cat >`!), swapMasterOutbound (os.WriteFile
// без проверки ошибки), removeMasterOutbound (tmp+rename). Разные пути = разный
// MTU-статус: shell-heredoc не атомарен, os.WriteFile молча глотал ошибку →
// событие «mtu ok» писалось при незаписанном конфиге. Теперь ОДИН билдер
// (tunnel.Params.MasterOutbound, уже ставит sockopt.mtu) и ОДНА запись
// (writeMasterConfigAtomic: temp в том же каталоге → fsync → rename).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// writeMasterConfigAtomic — единая точка записи config.json мастера для пакета api.
// Сама реализация живёт в balancer.WriteConfigAtomic (temp→fsync→rename): один
// код на оба пакета, без дублей (кросс-ревью 2026-12-04, Low).
func (s *Server) writeMasterConfigAtomic(data []byte) error {
	if err := balancer.MasterConfigFence(masterConfigPath, s.store); err != nil {
		return err
	}
	return writeMasterConfigAtomicWithPath(masterConfigPath, data)
}

// writeMasterConfigAtomicWithPath — вариант с явным путём (для ensureMasterIPv4DNS,
// который принимает path параметром). Та же атомарная семантика.
func writeMasterConfigAtomicWithPath(cfgPath string, data []byte) error {
	return balancer.WriteConfigAtomic(cfgPath, data)
}

// Откат меняет только outbound этой ноды: за время SSH другой обработчик
// мог обновить клиентов, маршруты или соседний outbound.
func (s *Server) restoreMasterOutbound(id string, before []byte, expected map[string]any) error {
	balancer.LockMasterConfig()
	changed, err := s.restoreOutboundLocked(id, before, expected)
	balancer.UnlockMasterConfig()
	if err != nil || !changed {
		return err
	}
	return s.restartXrayAndSync()
}

func (s *Server) restoreOutboundLocked(id string, before []byte, expected map[string]any) (bool, error) {
	current, err := os.ReadFile(masterConfigPath)
	if err != nil || bytes.Equal(current, before) {
		return false, err
	}
	var old, now map[string]any
	if json.Unmarshal(before, &old) != nil || json.Unmarshal(current, &now) != nil {
		return false, fmt.Errorf("не удалось прочитать конфигурацию мастера")
	}
	match := func(v any) bool { m, _ := v.(map[string]any); return m["tag"] == id }
	prev, _ := old["outbounds"].([]any)
	items, _ := now["outbounds"].([]any)
	i, j := slices.IndexFunc(prev, match), slices.IndexFunc(items, match)
	if i < 0 && j < 0 || i >= 0 && j >= 0 && reflect.DeepEqual(prev[i], items[j]) {
		return false, nil
	}
	if j < 0 {
		return false, fmt.Errorf("outbound удалён другой операцией")
	}
	want, err := json.Marshal(expected)
	if err != nil {
		return false, err
	}
	got, err := json.Marshal(items[j])
	if err != nil {
		return false, err
	}
	if !bytes.Equal(got, want) {
		return false, fmt.Errorf("outbound изменён другой операцией")
	}
	items = slices.Delete(items, j, j+1)
	if i >= 0 {
		items = slices.Insert(items, min(i, len(items)), prev[i])
	}
	now["outbounds"] = items
	if !reflect.DeepEqual(now, old) {
		before, err = json.MarshalIndent(now, "", "  ")
		if err != nil {
			return false, err
		}
	}
	return true, s.writeMasterConfigAtomic(before)
}

// rewriteMasterOutbound — единое ядро перестройки outbound ноды в config мастера.
// Удаляет старый outbound с tag=nodeID, добавляет mob (nil = только удалить),
// пересобирает clients всех user-inbound из БД (УРОК QA BUG#23: gRPC AddUser не
// персистится — перезапись без rebuild теряла клиентов), атомарно пишет config,
// рестартит xray + sync rules. Ошибка записи возвращается (не глотается молча).
//
// A-12: read→modify→write под ЕДИНЫМ masterConfigMu (балансировщик applyRoutingRules
// пишет тот же файл). Рестарт ВНЕ мьютекса — иначе deadlock (restart → SyncRulesNow
// → applyRoutingRules → снова masterConfigMu). Atomic rename уже не единственная
// защита: теперь оба писателя сериализованы на цикле транзакции.
func (s *Server) rewriteMasterOutbound(nodeID string, mob map[string]any) error {
	return s.rewriteOutboundIf(nodeID, mob, nil)
}

func (s *Server) rewriteOutboundIf(nodeID string, mob map[string]any, before []byte) error {
	balancer.LockMasterConfig()
	out, err := os.ReadFile(masterConfigPath)
	if err != nil {
		balancer.UnlockMasterConfig()
		return fmt.Errorf("config не прочитан: %w", err)
	}
	if before != nil {
		prev, e := tunnel.ReadMasterOutbound(before, nodeID)
		now, f := tunnel.ReadMasterOutbound(out, nodeID)
		if e != nil || f != nil || !reflect.DeepEqual(prev, now) {
			balancer.UnlockMasterConfig()
			return fmt.Errorf("исходящий туннель изменён")
		}
	}
	var cfg map[string]any
	if err := unmarshalJSONLogged(out, &cfg); err != nil {
		balancer.UnlockMasterConfig()
		return fmt.Errorf("config не JSON: %w", err)
	}
	ob, _ := cfg["outbounds"].([]any)
	var filtered []any
	for _, o := range ob {
		if m, ok := o.(map[string]any); ok && m["tag"] == nodeID {
			continue // убираем старый outbound ноды (замена, не дубликат)
		}
		filtered = append(filtered, o)
	}
	if mob != nil {
		filtered = append(filtered, mob)
	}
	cfg["outbounds"] = filtered
	s.rebuildConfigClients(cfg)
	writeErr := s.writeMasterConfigAtomic(marshalJSONIndentLogged(cfg))
	balancer.UnlockMasterConfig()
	if writeErr != nil {
		return writeErr
	}
	// A-10: ошибка рестарта/readiness — НЕ success. Прежде restartXrayAndSync
	// возвращал void, и rewriteMasterOutbound завершался nil даже при упавшем
	// xray; caller фиксировал «apply ok». Теперь ошибка доходит до caller.
	if err := s.restartXrayAndSync(); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	return nil
}
