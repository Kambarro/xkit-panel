package bot

import (
	"context"
	"fmt"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func (b *Bot) controlCheck(ctx context.Context, n store.Node) controlView {
	ssh, d, ok, err := b.control.Check(ctx, n)
	if err != nil {
		return controlView{text: "Не удалось проверить актуальный маршрут. Обновите карточку."}
	}
	vpn := "передача не подтверждена"
	if ok {
		vpn = fmt.Sprintf("HTTPS через туннель · %d мс", d.Milliseconds())
	}
	v := controlView{text: fmt.Sprintf("%s · %s\nVPN: %s\nSSH: %s", esc(controlLabel(n.Name)), time.Now().Format("15:04:05 MST"), vpn, controlSSH(ssh))}
	v.button("К ноде", "op:node:"+n.ID)
	return v
}

func (b *Bot) controlCompare(ctx context.Context, n store.Node) controlView {
	r := b.control.Compare(ctx, n)
	v := controlView{text: "Сравнение не завершено. Проверьте доступ, установку и занятость ноды."}
	v.button("К ноде", "op:node:"+n.ID)
	if r.Error != "" || !r.Isolated || !r.Done || r.Running || r.NodeID != n.ID || r.Original != n.Tunnel {
		return v
	}
	v.text = esc(controlLabel(n.Name)) + " · замер до ноды, не до интернета. Транспорт не менялся.\n"
	seen := make(map[string]bool)
	for _, m := range r.Results {
		line := "нет ответа"
		if m.Skipped {
			line = "пропущен"
		} else if m.OK {
			line = fmt.Sprintf("%.1f Мбит/с · %.0f мс", m.DownloadMbps, m.RTTMs)
			tr := m.Transport
			if n.Enabled && tr != n.Tunnel && tr != "awg" && tunnel.Transport(tr).PortProtocol() != "" && !seen[tr] && b.control.Plan != nil && b.control.Apply != nil {
				seen[tr] = true
				v.choices = append(v.choices, controlStep{label: "Проверить план · " + tr, run: func(ctx context.Context) controlView { return b.controlPlan(ctx, n, tr) }})
			}
		}
		v.text += fmt.Sprintf("\n%s · %s: %s", esc(m.Transport), esc(m.Family), line)
	}
	if n.Enabled && r.Best != "" {
		v.text += "\nБыстрее без переноса порта: " + esc(r.Best+" · "+r.BestFamily)
	}
	return v
}

func (b *Bot) controlPlan(ctx context.Context, n store.Node, tr string) controlView {
	p := b.control.Plan(ctx, n, tr)
	v := controlView{text: "Смена не подтверждена. Проверьте маршрут и порт в панели."}
	v.button("К ноде", "op:node:"+n.ID)
	if !p.Applicable || p.Conflict || p.Shared443 || p.ID != n.ID || p.OriginalPort != n.Port || string(p.Transport) != tr || p.Port <= 0 || p.Port > 65535 || len(p.Revision) != 64 {
		return v
	}
	v.text = fmt.Sprintf("<b>%s</b> · %s\n%s :%d → %s :%d/%s\nПлан проверен. Возможны переподключение клиентов и перерыв связи с ботом. Применить?", esc(controlLabel(n.Name)), esc(controlLabel(n.Host)), esc(n.Tunnel), n.Port, esc(tr), p.Port, p.Transport.PortProtocol())
	v.choices = []controlStep{{label: "Подтвердить смену транспорта", write: true, run: func(ctx context.Context) controlView {
		out := controlView{text: "Смена не подтверждена. Проверьте ноду и журнал в панели. Не повторяйте действие вслепую."}
		if b.control.Apply(ctx, n, p) {
			out.text = fmt.Sprintf("%s · применено: %s :%d. Проверьте VPN отдельно.", esc(controlLabel(n.Name)), esc(tr), p.Port)
		}
		out.button("К ноде", "op:node:"+n.ID)
		return out
	}}}
	return v
}
