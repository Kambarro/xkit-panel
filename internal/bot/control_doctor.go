package bot

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
)

func (b *Bot) controlDoctor(ctx context.Context, kind, arg string) controlView {
	if b.control == nil || b.control.Doctor == nil {
		return controlView{text: "Доктор недоступен."}
	}
	if kind == "diagnose" {
		b.controlMu.Lock()
		defer b.controlMu.Unlock()
		return b.controlStartLocked(ctx, controlStep{label: "Диагностика", run: func(ctx context.Context) controlView {
			ts, checks := b.control.Doctor(ctx, true)
			return b.doctorPage(ts, checks, 0)
		}})
	}
	ts, checks := b.control.Doctor(ctx, false)
	if kind == "fix" {
		for _, c := range checks {
			if c.Key != arg || !b.canFix(ts, c) {
				continue
			}
			v := controlView{text: fmt.Sprintf("Запустить остановленный Xray на ноде %s (%s)? Доктор проверит конфигурацию и ответ агента. Транспорт не изменится.", esc(controlLabel(c.Name)), esc(controlLabel(c.NodeHost)))}
			v.choices = []controlStep{{label: "Подтвердить запуск Xray", write: true, run: func(ctx context.Context) controlView {
				result := controlView{text: "Запуск не подтверждён. Повторите диагностику."}
				if b.control.Fix(ctx, c) {
					result.text = "Агент подтвердил работу Xray. Доступ через VPN проверьте отдельно."
				}
				result.button("К ноде", "op:node:"+c.NodeID)
				result.button("Проверить заново", "op:diagnose")
				return result
			}}}
			return b.controlOffer(v)
		}
		return controlView{text: "Проверка устарела. Запустите Доктор заново.", rows: [][][2]string{{{"Доктор", "m:doctor"}}}}
	}
	start, _ := strconv.Atoi(arg)
	return b.doctorPage(ts, checks, start)
}

func (b *Bot) canFix(ts int64, c doctorapi.Check) bool {
	age := time.Since(time.Unix(ts, 0))
	return age >= 0 && age < time.Hour && b.control.Fix != nil && c.Key != "" && c.NodeID != "" && c.Code == "xray" && c.Status == "error" && c.Fixable && !c.Repairable
}

func (b *Bot) doctorPage(ts int64, checks []doctorapi.Check, start int) controlView {
	v := controlView{text: "Нет отчёта. Возможно, проверка уже идёт."}
	v.button("Проверить заново", "op:diagnose")
	if len(checks) == 0 || ts == 0 {
		return v
	}
	var issues []doctorapi.Check
	for _, c := range checks {
		if c.Status != "ok" && c.Status != "info" {
			issues = append(issues, c)
		}
	}
	v.text = fmt.Sprintf("<b>Доктор</b> · %s\nПроблемы и непроверенные пункты: %d", time.Unix(ts, 0).Format("02.01 15:04 MST"), len(issues))
	if start < 0 || start >= len(issues) {
		start = 0
	}
	for _, c := range issues[start:min(start+controlPageSize, len(issues))] {
		status := "не проверено"
		if c.Status == "error" {
			status = "ошибка"
		} else if c.Status == "warn" {
			status = "предупреждение"
		}
		v.text += "\n" + esc(controlLabel(c.Name)) + " — " + status
		if b.canFix(ts, c) {
			v.button("Запустить · "+controlLabel(c.Name), "op:fix:"+c.Key)
		}
	}
	if len(issues) > 0 {
		v.text += "\n\nПодробности и остальные исправления — в панели."
	}
	v.pages("op:doctor:", start, len(issues))
	return v
}
