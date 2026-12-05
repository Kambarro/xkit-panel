package bot

// Транспорт доставки Telegram: прямой HTTPS, а если API недоступен (блокировка
// на мастере) — SOCKS5 через SSH-туннель на живую зарубежную ноду.
// УРОК main XKIT (telegram transport): каналы проверяются и восстанавливаются сами
// (~20с), при недоступности всех — терпеливо ждём подъёма любого, не crash-loop.

import (
	"context"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/logx"
	"net/http"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodecomm"
	"golang.org/x/net/proxy"
)

const tgProbeURL = "https://api.telegram.org/"

// transport — переключатель прямой/туннельный клиент + SSH -D процесс.
type transport struct {
	mu     sync.Mutex
	client *http.Client        // текущий активный клиент (direct или socks)
	mode   string              // "direct" | "tunnel" | ""
	ssh    *nodecomm.Tunnel    // SSH -D процесс (одна реализация с tgproxy)
	nodes  func() []tunnelNode // живые ноды-кандидаты (из store)
	stopCh chan struct{}
	wg     sync.WaitGroup
}

type tunnelNode struct {
	ID   string
	Host string
}

func newTransport(sshKey string, nodes func() []tunnelNode) *transport {
	return &transport{
		client: &http.Client{Timeout: 40 * time.Second},
		mode:   "direct",
		ssh:    nodecomm.NewTunnel(sshKey),
		nodes:  nodes,
		stopCh: make(chan struct{}),
	}
}

// httpClient — текущий клиент для всех Telegram-запросов.
func (t *transport) httpClient() *http.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.client
}

func (t *transport) status() (mode, node string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.mode, t.ssh.Host()
}

// start — монитор канала: раз в 20с проверяет прямой доступ; при отвале поднимает
// SSH -D туннель на лучшую живую ноду; при смерти туннеля/ноды — переподключает.
func (t *transport) start(ctx context.Context) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		t.check(ctx) // сразу при старте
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

func (t *transport) stop() {
	close(t.stopCh)
	t.wg.Wait()
	t.ssh.Stop()
}

// directOK — короткая проба прямого доступа к Telegram API.
func directOK(ctx context.Context) bool {
	c := &http.Client{Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "GET", tgProbeURL, nil)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

func (t *transport) check(ctx context.Context) {
	if directOK(ctx) {
		t.mu.Lock()
		wasTunnel := t.mode == "tunnel"
		t.mu.Unlock()
		if wasTunnel {
			// прямой доступ вернулся — гасим туннель, возвращаемся на direct
			t.ssh.Stop()
			t.mu.Lock()
			t.client = &http.Client{Timeout: 40 * time.Second}
			t.mode = "direct"
			t.mu.Unlock()
			logx.Component("bot-transport").Info("прямой доступ к Telegram восстановлен → direct")
		}
		return
	}
	// прямой недоступен: нужен туннель
	curHost := t.ssh.Host()
	alive := t.ssh.Alive()

	// туннель жив? проверим SOCKS-порт реальным запросом через него
	if alive && curHost != "" && t.socksOK(ctx) {
		return // всё работает через текущую ноду
	}
	// выбираем ноду-кандидата (исключая умершую)
	cands := t.nodes()
	var pick *tunnelNode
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
		logx.Component("bot-transport").Warn("Telegram недоступен, живых нод нет — ждём")
		return
	}
	if err := t.dialTunnel(pick.Host); err != nil {
		logx.Component("bot-transport").Warn("туннель не поднялся", "node", pick.Host, "err", err)
		return
	}
	logx.Component("bot-transport").Info("Telegram через SSH-туннель", "node", pick.Host, "socks", t.ssh.SocksAddr())
}

// socksOK — проба Telegram через текущий SOCKS-клиент.
func (t *transport) socksOK(ctx context.Context) bool {
	t.mu.Lock()
	c := t.client
	t.mu.Unlock()
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, "GET", tgProbeURL, nil)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// dialTunnel — SSH -D на ноду (процесс живёт в nodecomm) + SOCKS5-клиент.
func (t *transport) dialTunnel(host string) error {
	if err := t.ssh.Start(host); err != nil {
		return err
	}
	dialer, err := socksDialer(t.ssh.SocksAddr())
	if err != nil {
		t.ssh.Stop()
		return err
	}
	client := &http.Client{
		Timeout:   40 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext},
	}
	t.mu.Lock()
	t.client = client
	t.mode = "tunnel"
	t.mu.Unlock()
	return nil
}

// socksDialer — SOCKS5 dialer через addr (127.0.0.1:port).
func socksDialer(addr string) (proxy.ContextDialer, error) {
	d, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("SOCKS5 dialer без ContextDialer")
	}
	return cd, nil
}
