package balancer

import (
	"context"
	"fmt"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

const DNSExit = "dns_exit"

type dnsRound struct {
	endpoint, path, exit int
	partial              bool
}

func (d *dnsRound) observe(state string, result probeResult) {
	switch result.skip {
	case DNSEndpoint:
		d.endpoint++
	case DNSPathUnverified:
		d.path++
	case DNSExit:
		d.exit++
	default:
		// Partial recovery and contention are not a new episode.
		if state == store.HealthUnverified || state == "down" && (!result.known || result.ok) {
			d.partial = true
		}
	}
}

func (c *Controller) reportDNS(ctx context.Context, d dnsRound, notify bool, cooldown int) {
	var message string
	if d.endpoint+d.path+d.exit > 0 {
		message = "⚠️ Проверка путей VPN."
		if d.endpoint > 0 {
			message += fmt.Sprintf(" Мастер не смог разрешить имя подключения. Нод: %d.", d.endpoint)
		}
		if d.path > 0 {
			message += fmt.Sprintf(" Адрес выбранного пути не подтверждён. Нод: %d.", d.path)
		}
		if d.exit > 0 {
			message += fmt.Sprintf(" Не удалось разрешить контрольное имя внутри AWG. Нод: %d.", d.exit)
		}
		message += " Проверьте «Настройки → DNS серверов» и подключение нод."
	} else if d.partial {
		return
	}
	ref, err := c.store.DNSHealthIncident(ctx, message)
	if err != nil {
		logf("не удалось записать состояние проверки DNS")
		return
	}
	if ref == "" || !notify || c.NotifyAdmin == nil || !c.shouldNotify("dns_health", time.Duration(cooldown)*time.Minute) {
		return
	}
	// Never hold the probe loop or the SQLite transaction during delivery.
	send := c.NotifyAdmin
	c.wg.Go(func() {
		deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if send(deadline, message) == nil && c.store.MarkDNSHealthSent(ctx, ref) != nil {
			logf("не удалось сохранить подтверждение уведомления DNS")
		}
	})
}
