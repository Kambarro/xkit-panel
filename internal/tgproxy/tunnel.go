package tgproxy

// Транспорт каскада для Telegram-прокси: SOCKS5 через SSH-туннель на живую ноду.
// УРОК (владелец): «нет смысла выбирать страну — пусть ходит через любую ноду,
// может даже лучшую; нода отвалится — пойдёт через другую». Без выбора страны,
// авто-failover. ВСЕГДА через туннель: Telegram-прокси не должен палить IP мастера,
// даже если Telegram доступен напрямую.
//
// Сам SSH-процесс живёт в internal/nodecomm — одна реализация на bot и tgproxy.

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/logx"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodecomm"
)

// Node — нода-кандидат для туннеля.
type Node struct {
	ID   string
	Host string
}

// Tunnel — SSH -D SOCKS5 на живую ноду с авто-failover.
type Tunnel struct {
	ssh      *nodecomm.Tunnel
	nodes    func() []Node // живые ноды (из store, отсортированы по quality)
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	onSwitch func(socksAddr, nodeHost string) // callback при смене туннеля (перезапуск mtg)
}

// NewTunnel — sshKey путь к ключу нод, nodes — источник живых нод.
func NewTunnel(sshKey string, nodes func() []Node) *Tunnel {
	return &Tunnel{
		ssh:    nodecomm.NewTunnel(sshKey),
		nodes:  nodes,
		stopCh: make(chan struct{}),
	}
}

// OnSwitch — callback при подъёме/смене туннеля (mtg перезапускается с новым SOCKS).
func (t *Tunnel) OnSwitch(fn func(socksAddr, nodeHost string)) { t.onSwitch = fn }

// SocksAddr — текущий SOCKS5 адрес ("" если туннель не поднят).
func (t *Tunnel) SocksAddr() string { return t.ssh.SocksAddr() }

// NodeHost — текущая нода туннеля.
func (t *Tunnel) NodeHost() string { return t.ssh.Host() }

// Start — монитор: раз в 20с проверяет туннель; при отвале — переподключает на другую ноду.
func (t *Tunnel) Start(ctx context.Context) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		t.check(ctx)
		for {
			select {
			case <-t.stopCh:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				t.check(ctx)
			}
		}
	}()
}

// Stop — гасит туннель и монитор. Повторный вызов безопасен.
func (t *Tunnel) Stop() {
	t.stopOnce.Do(func() { close(t.stopCh) })
	t.wg.Wait()
	t.ssh.Stop()
}

func (t *Tunnel) check(ctx context.Context) {
	curHost := t.ssh.Host()
	alive := t.ssh.Alive()
	addr := t.ssh.SocksAddr()

	// туннель жив? SOCKS-порт отвечает + TCP через него к Telegram DC
	if alive && curHost != "" && addr != "" && socksProbe(ctx, addr) {
		return
	}
	// выбираем ноду (исключая умершую; nodes() уже отсортированы по quality)
	cands := t.nodes()
	var pick *Node
	for i := range cands {
		if cands[i].Host != curHost || !alive {
			pick = &cands[i]
			break
		}
	}
	if pick == nil && len(cands) > 0 {
		pick = &cands[0]
	}
	if pick == nil {
		logx.Component("tgproxy-tunnel").Info("живых нод нет — ждём")
		return
	}
	if err := t.ssh.Start(pick.Host); err != nil {
		logx.Component("tgproxy-tunnel").Warn("туннель не поднялся", "node", pick.Host, "err", err)
		return
	}
	logx.Component("tgproxy-tunnel").Info("SOCKS поднят", "socks", t.ssh.SocksAddr(), "node", pick.Host)
	if t.onSwitch != nil {
		t.onSwitch(t.ssh.SocksAddr(), pick.Host)
	}
}

// socksProbe — TCP-соединение через SOCKS5 к Telegram DC (149.154.167.50:443).
func socksProbe(ctx context.Context, addr string) bool {
	dialer, err := socksDialer(addr)
	if err != nil {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(pctx, "tcp", "149.154.167.50:443")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
