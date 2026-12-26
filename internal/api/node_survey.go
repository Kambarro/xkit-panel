package api

// node_survey.go — HTTP/доменный мост опроса транспортов ноды. Замеры и сам
// survey — в internal/nodesapi/survey.go и survey_bench.go (шаги B1/B2);
// здесь остались хендлеры-обёртки и вставка временного правила в мастер
// (тесно связана с xray-API и реестром правил балансировщика).

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/xray"
	router "github.com/xtls/xray-core/app/router"
)

// SurveyReport — отчёт survey ноды (тип живёт в nodesapi, шаг B2).
type SurveyReport = nodesapi.SurveyReport

// surveyCandidates — транспорты, которые опрашивает survey (данные живут в nodesapi).
var surveyCandidates = nodesapi.SurveyCandidates

// surveyRunning — идёт ли survey этой ноды (guard для смены транспорта/повтора).
func surveyRunning(nodeID string) bool { return nodesapi.SurveyRunning(nodeID) }

// POST /api/nodes/survey {id} — запуск опроса транспортов (background job).
func (s *Server) surveyStart(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().SurveyStartGuarded(w, r, s.reserveSurvey)
}

// A check alone races the next startApplyJob (including a return to the
// legacy path). Borrow the slot without replacing the last apply result.
func (s *Server) reserveSurvey(id string) func() {
	if !s.pathGuard.TryLock() {
		return nil
	}
	defer s.pathGuard.Unlock()
	applyJobsMu.Lock()
	defer applyJobsMu.Unlock()
	if surveyReserved[id] {
		return nil
	}
	previous := applyJobs[id]
	if previous != nil {
		previous.mu.Lock()
		busy := previous.running
		previous.mu.Unlock()
		if busy {
			return nil
		}
	}
	surveyReserved[id] = true
	return func() {
		applyJobsMu.Lock()
		defer applyJobsMu.Unlock()
		delete(surveyReserved, id)
	}
}

// GET /api/nodes/survey?id= — прогресс + результаты (UI polling).
func (s *Server) surveyStatus(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().SurveyStatus(w, r)
}

func (s *Server) insertSurveyRule(ctx context.Context, ruleTag, inboundTag, nodeID string) error {
	// сериализация с syncAllRules/Assign: иначе устаревший снапшот сотрёт свежие правила
	s.xray.LockRules()
	defer s.xray.UnlockRules()
	surveyRule := &router.RoutingRule{
		RuleTag:    ruleTag,
		InboundTag: []string{inboundTag},
		TargetTag:  &router.RoutingRule_Tag{Tag: nodeID},
	}
	data, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return fmt.Errorf("master config недоступен: %w", err)
	}
	var cfg map[string]any
	if unmarshalJSONLogged(data, &cfg) != nil {
		return fmt.Errorf("master config не парсится")
	}
	routing, _ := cfg["routing"].(map[string]any)
	if routing == nil {
		return fmt.Errorf("master config без routing-секции")
	}
	routingJSON := marshalJSONLogged(routing)
	parsed, err := xray.ParseRoutingConfig(string(routingJSON))
	if err != nil {
		return fmt.Errorf("parse routing: %w", err)
	}
	rules := parsed.Rule
	// вставка ПЕРЕД первым catch-all (port 0-65535, без user/inboundTag/ruleTag)
	idx := len(rules)
	for i, r := range rules {
		if isCatchAllRule(r) {
			idx = i
			break
		}
	}
	newRules := make([]*router.RoutingRule, 0, len(rules)+1)
	newRules = append(newRules, rules[:idx]...)
	newRules = append(newRules, surveyRule)
	newRules = append(newRules, rules[idx:]...)
	// A-13: регистрируем в реестре и сливаем активные survey-правила (чужие).
	// Свой ruleTag уже в newRules — MergeSurveyRules его не дублирует.
	balancer.RegisterSurveyRule(surveyRule)
	newRules = balancer.MergeSurveyRules(newRules)
	return s.xray.ReplaceRules(ctx, newRules, parsed.BalancingRule)
}

// isCatchAllRule shares policy with both survey and controller rule insertion.
func isCatchAllRule(r *router.RoutingRule) bool {
	return xray.IsCatchAllRule(r)
}
