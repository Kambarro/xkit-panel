package bot

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

// Control is installed before polling. No HTTP credentials or HTTP handlers.
type Control struct {
	Health   func() (int64, string)
	HasLinks func(uuid, email, name, subID string) bool
	Doctor   func(context.Context, bool) (int64, []doctorapi.Check)
	Fix      func(context.Context, doctorapi.Check) bool
	Plan     func(context.Context, store.Node, string) nodesapi.TransportPlan
	Apply    func(context.Context, store.Node, nodesapi.TransportPlan) bool
	Check    func(context.Context, store.Node) (nodesapi.SSHState, time.Duration, bool, error)
	Compare  func(context.Context, store.Node) nodesapi.SurveyReport
	History  func(store.Node) (nodesapi.SSHState, int)
	Toggle   func(context.Context, store.Node) bool
}

func (b *Bot) SetControl(c *Control) {
	b.control = c
	if c != nil {
		b.overviewHealth = c.Health
	}
}

type controlView struct {
	text    string
	rows    [][][2]string
	choices []controlStep
}

func (v *controlView) button(text, data string) { v.rows = append(v.rows, [][2]string{{text, data}}) }
func controlLabel(s string) string              { return fmt.Sprintf("%.64s", strings.Join(strings.Fields(s), " ")) }

func (b *Bot) controlMenu(ctx context.Context, chat int64, action string) {
	if chat <= 0 || chat != b.adminID || ctx.Err() != nil {
		return
	}
	v := b.controlPage(ctx, action)
	if v.text == "" {
		v.text = "Данные устарели. Откройте раздел заново."
	}
	if action != "nodes" {
		v.button("← Ноды", "m:nodes")
	}
	v.button("Главное меню", "m:main")
	b.sendMessage(ctx, chat, v.text, kb(v.rows))
}

const controlPageSize = 10

func (v *controlView) pages(prefix string, start, total int) {
	var row [][2]string
	if start > 0 {
		row = append(row, [2]string{"←", prefix + strconv.Itoa(start-controlPageSize)})
	}
	if start+controlPageSize < total {
		row = append(row, [2]string{"→", prefix + strconv.Itoa(start+controlPageSize)})
	}
	if len(row) > 0 {
		v.rows = append(v.rows, row)
	}
}

func (b *Bot) controlPage(ctx context.Context, action string) controlView {
	kind, arg, _ := strings.Cut(action, ":")
	if kind == "next" || kind == "status" || kind == "cancel" {
		return b.controlContinue(ctx, kind, arg)
	}
	if kind == "doctor" || kind == "fix" || kind == "diagnose" {
		return b.controlDoctor(ctx, kind, arg)
	}
	ns, err := b.store.AllNodesFullContext(ctx)
	if err != nil {
		return controlView{text: "Не удалось прочитать ноды."}
	}
	if kind == "nodes" {
		start := 0
		if arg != "" {
			start, err = strconv.Atoi(arg)
			if err != nil || start < 0 || start >= len(ns) {
				return controlView{}
			}
		}
		v := controlView{text: "<b>Ноды</b> · выберите сервер"}
		if len(ns) == 0 {
			v.text = "Нод нет. Добавьте в панели."
		}
		for _, n := range ns[start:min(start+controlPageSize, len(ns))] {
			v.button(controlLabel(n.Name+" · "+n.Country)+" · "+controlHealth(n), "op:node:"+n.ID)
		}
		v.pages("op:nodes:", start, len(ns))
		b.controlMu.Lock()
		if j := b.operation; j != nil && !j.expired() {
			v.button("Последняя операция", "op:status:"+j.key)
		}
		b.controlMu.Unlock()
		return v
	}
	for _, n := range ns {
		if n.ID != arg || arg == "" {
			continue
		}
		if (kind == "check" || kind == "survey") && b.control != nil && n.Health != "provisioning" && !n.Billing.Limited() {
			b.controlMu.Lock()
			defer b.controlMu.Unlock()
			if kind == "check" && b.control.Check != nil {
				return b.controlStartLocked(ctx, controlStep{label: "Проверка SSH и VPN", run: func(ctx context.Context) controlView { return b.controlCheck(ctx, n) }})
			}
			if kind == "survey" && b.control.Compare != nil {
				return b.controlStartLocked(ctx, controlStep{label: "Сравнение транспортов без переключения", run: func(ctx context.Context) controlView { return b.controlCompare(ctx, n) }})
			}
		}
		var awgPort int
		if b.store.DB().QueryRowContext(ctx, `SELECT COALESCE((SELECT port FROM awg_cascades WHERE node_id=? AND enabled=1),0)`, n.ID).Scan(&awgPort) != nil {
			return controlView{text: "Не удалось проверить каскад ноды."}
		}
		canToggle := awgPort == 0 && n.Tunnel != "awg" && b.control != nil && b.control.Toggle != nil && n.Health != "provisioning" && n.TunnelCfg != "" && (n.Enabled || !n.Billing.Limited() && (n.Expiry == 0 || n.Expiry > time.Now().Unix()))
		toggle := "Включить"
		if n.Enabled {
			toggle = "Выключить"
		}
		if kind == "toggle" && canToggle {
			if n.Enabled {
				reserve := false
				for _, r := range ns {
					if r.ID != n.ID && r.Enabled && r.Health == "alive" && r.TunnelCfg != "" && !r.Billing.Limited() && (r.Expiry == 0 || r.Expiry > time.Now().Unix()) {
						reserve = true
						break
					}
				}
				if !reserve {
					return controlView{text: "Нет доступной резервной ноды. Отключение в боте запрещено."}
				}
			}
			v := controlView{text: fmt.Sprintf("%s ноду %s (%s)? Изменится маршрутизация клиентов. Возможна потеря связи с ботом.", toggle, esc(controlLabel(n.Name)), esc(controlLabel(n.Host)))}
			v.choices = []controlStep{{label: "Подтвердить: " + toggle, write: true, run: func(ctx context.Context) controlView {
				text := "Изменение не подтверждено. Проверьте состояние ноды и маршруты в панели."
				if b.control.Toggle(ctx, n) {
					text = "Нода включена в настройках."
					if n.Enabled {
						text = "Нода выключена в настройках."
					}
				}
				out := controlView{text: text}
				out.button("К ноде", "op:node:"+n.ID)
				return out
			}}}
			return b.controlOffer(v)
		}
		if kind == "node" {
			var ssh nodesapi.SSHState
			recovery := 0
			if b.control != nil && b.control.History != nil {
				ssh, recovery = b.control.History(n)
			}
			health := controlHealth(n)
			if recovery > 0 {
				health += fmt.Sprintf(" · восстановление %d/3", recovery)
			}
			v := controlView{text: fmt.Sprintf("<b>%s</b> · %s\n%s\nVPN (последний статус): %s\nТуннель Xray: %s :%d\nSSH :%d — %s\nАренда: %s\nТрафик за период: %s", esc(controlLabel(n.Name)), esc(controlLabel(n.Country)), esc(controlLabel(n.Host)), health, esc(controlLabel(n.Tunnel)), n.Port, n.SSHPort, controlSSH(ssh), rentalLabel(time.Now(), n.Expiry, "02.01.2006"), humanBytes(n.Billing.UsedBytes))}
			if n.Billing.Limited() {
				v.text += " · лимит исчерпан"
			}
			if awgPort != 0 {
				v.text += fmt.Sprintf("\nКаскад AWG :%d · управление в панели", awgPort)
			}
			if canToggle {
				v.button(toggle, "op:toggle:"+n.ID)
			}
			if b.control != nil && n.Health != "provisioning" && !n.Billing.Limited() {
				if b.control.Check != nil {
					v.button("Проверить VPN и SSH", "op:check:"+n.ID)
				}
				if b.control.Compare != nil {
					v.button("Сравнить транспорты · 16 МиБ на замер", "op:survey:"+n.ID)
				}
			}
			v.button("Аренда", "nx:"+n.ID)
			v.button("Обновить", "op:node:"+n.ID)
			return v
		}
	}
	return controlView{}
}
func controlHealth(n store.Node) string {
	switch {
	case !n.Enabled:
		return "выкл"
	case n.Health == "provisioning":
		return "установка"
	case n.Billing.Limited():
		return "лимит"
	case n.Health == "alive":
		return "вкл · VPN OK"
	case n.Health == "down":
		return "вкл · VPN DOWN"
	}
	return "вкл · нет данных"
}
func controlSSH(s nodesapi.SSHState) string {
	text := map[string]string{"available": "доступен", "unavailable": "недоступен"}[s.Status]
	if text == "" || s.CheckedAt == 0 {
		return "нет свежих данных"
	}
	return text + " · " + time.Unix(s.CheckedAt, 0).Format("15:04:05 MST")
}
