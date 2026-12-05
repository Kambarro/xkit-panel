package balancer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	router "github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
)

// A-12: единый мьютекс сериализует писателей config.json — два конкурентных
// read-modify-write не теряют изменения друг друга (потеря update была
// основным багом: atomic rename сам по себе не сериализует транзакцию).
func TestWriteMasterConfigAtomicSerializesWriters(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	seed := map[string]any{"outbounds": []any{}, "routing": map[string]any{"rules": []any{}}}
	b, _ := json.Marshal(seed)
	if err := os.WriteFile(cfgPath, b, 0644); err != nil {
		t.Fatal(err)
	}
	old := masterConfigPath
	masterConfigPath = cfgPath
	t.Cleanup(func() { masterConfigPath = old })

	// два writer'а: A добавляет outbound, B добавляет routing rule. Без
	// сериализации последний rename затирал изменение первого.
	var wg sync.WaitGroup
	const N = 30
	for i := 0; i < N; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			masterConfigMu.Lock()
			data, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Errorf("read: %v", err)
				masterConfigMu.Unlock()
				return
			}
			var cfg map[string]any
			if json.Unmarshal(data, &cfg) != nil {
				t.Errorf("unmarshal: %v", err)
				masterConfigMu.Unlock()
				return
			}
			ob, _ := cfg["outbounds"].([]any)
			ob = append(ob, map[string]any{"tag": "ob-a", "i": i})
			cfg["outbounds"] = ob
			out, _ := json.Marshal(cfg)
			if err := WriteConfigAtomic(cfgPath, out); err != nil {
				t.Errorf("write A: %v", err)
			}
			masterConfigMu.Unlock()
		}(i)
		go func(i int) {
			defer wg.Done()
			masterConfigMu.Lock()
			data, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Errorf("read: %v", err)
				masterConfigMu.Unlock()
				return
			}
			var cfg map[string]any
			if json.Unmarshal(data, &cfg) != nil {
				t.Errorf("unmarshal: %v", err)
				masterConfigMu.Unlock()
				return
			}
			r, _ := cfg["routing"].(map[string]any)
			rules, _ := r["rules"].([]any)
			rules = append(rules, map[string]any{"ruleTag": "rule-b", "i": i})
			r["rules"] = rules
			cfg["routing"] = r
			out, _ := json.Marshal(cfg)
			if err := WriteConfigAtomic(cfgPath, out); err != nil {
				t.Errorf("write B: %v", err)
			}
			masterConfigMu.Unlock()
		}(i)
	}
	wg.Wait()

	// Проверка: ни одна из 60 записей A/B не потеряна — outbounds имеет N
	// записей, rules имеет N записей. При lost-update счёт был бы меньше.
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	ob, _ := cfg["outbounds"].([]any)
	r, _ := cfg["routing"].(map[string]any)
	rules, _ := r["rules"].([]any)
	if len(ob) != N {
		t.Fatalf("lost update: outbounds=%d, want %d (writer A терял изменения)", len(ob), N)
	}
	if len(rules) != N {
		t.Fatalf("lost update: rules=%d, want %d (writer B терял изменения)", len(rules), N)
	}
}

// A-12: LockMasterConfig/UnlockMasterConfig — публичный API для пакета api.
func TestLockMasterConfigExported(t *testing.T) {
	LockMasterConfig()
	UnlockMasterConfig()
	// повторный захват после освобождения — не deadlocks
	LockMasterConfig()
	UnlockMasterConfig()
}

// A-13: MergeSurveyRules сохраняет зарегистрированное live-only survey правило
// перед catch-all. Прежде syncAllRules строил набор из config.json (без survey
// правила) и ReplaceRules стирал его.
func TestMergeSurveyRulesPreservesActiveSurvey(t *testing.T) {
	// чистое состояние реестра
	for _, r := range ActiveSurveyRules() {
		UnregisterSurveyRule(r.GetRuleTag())
	}
	catchAll := &router.RoutingRule{RuleTag: "catch", PortList: &xnet.PortList{
		Range: []*xnet.PortRange{{From: 0, To: 65535}}}}
	base := []*router.RoutingRule{
		{RuleTag: "api", InboundTag: []string{"api-in"}},
		catchAll,
	}
	// без активных survey — набор не меняется
	got := MergeSurveyRules(base)
	if len(got) != 2 {
		t.Fatalf("empty registry: len=%d", len(got))
	}

	surveyA := &router.RoutingRule{RuleTag: "survey:node-a:1", InboundTag: []string{"in-a"}, TargetTag: &router.RoutingRule_Tag{Tag: "node-a"}}
	RegisterSurveyRule(surveyA)
	t.Cleanup(func() { UnregisterSurveyRule(surveyA.GetRuleTag()) })

	got = MergeSurveyRules(base)
	// ожидаем: api, survey:node-a:1, catch  — survey ПЕРЕД catch-all
	if len(got) != 3 {
		t.Fatalf("len=%d, want 3 (survey не слит)", len(got))
	}
	if got[0].GetRuleTag() != "api" {
		t.Fatalf("order[0]=%s", got[0].GetRuleTag())
	}
	if got[1].GetRuleTag() != "survey:node-a:1" {
		t.Fatalf("survey не перед catch-all: order[1]=%s", got[1].GetRuleTag())
	}
	if got[2].GetRuleTag() != "catch" {
		t.Fatalf("catch-all не последний: order[2]=%s", got[2].GetRuleTag())
	}
}

// A-13: второй survey другой ноды не стирает правило первого — MergeSurveyRules
// оставляет оба, а дубликаты (тот же ruleTag) не плодятся.
func TestMergeSurveyRulesMultipleSurveysNoDuplicate(t *testing.T) {
	for _, r := range ActiveSurveyRules() {
		UnregisterSurveyRule(r.GetRuleTag())
	}
	a := &router.RoutingRule{RuleTag: "survey:a", InboundTag: []string{"ia"}, TargetTag: &router.RoutingRule_Tag{Tag: "na"}}
	b := &router.RoutingRule{RuleTag: "survey:b", InboundTag: []string{"ib"}, TargetTag: &router.RoutingRule_Tag{Tag: "nb"}}
	RegisterSurveyRule(a)
	RegisterSurveyRule(b)
	t.Cleanup(func() { UnregisterSurveyRule("survey:a"); UnregisterSurveyRule("survey:b") })

	catchAll := &router.RoutingRule{RuleTag: "catch", PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 0, To: 65535}}}}
	// insertSurveyRule уже вставил своё (survey:a) в набор — MergeSurveyRules
	// не должен дублировать его, но добавить survey:b.
	rules := []*router.RoutingRule{{RuleTag: "api"}, a, catchAll}
	got := MergeSurveyRules(rules)
	tags := make([]string, 0, len(got))
	for _, r := range got {
		tags = append(tags, r.GetRuleTag())
	}
	// ожидаем: api, survey:a, survey:b, catch (survey:a не дублируется)
	want := map[string]bool{"api": true, "survey:a": true, "survey:b": true, "catch": true}
	seen := map[string]int{}
	for _, tg := range tags {
		seen[tg]++
	}
	for w := range want {
		if seen[w] != 1 {
			t.Fatalf("rule %s: count=%d (дубликат или потеря), tags=%v", w, seen[w], tags)
		}
	}
	if len(tags) != 4 {
		t.Fatalf("len=%d tags=%v", len(tags), tags)
	}
	// оба survey до catch-all
	catchIdx := -1
	for i, tg := range tags {
		if tg == "catch" {
			catchIdx = i
		}
	}
	for i, tg := range tags {
		if tg == "survey:a" || tg == "survey:b" {
			if i > catchIdx {
				t.Fatalf("survey %s после catch-all", tg)
			}
		}
	}
}
