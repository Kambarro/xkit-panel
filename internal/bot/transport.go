package bot

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

// A connection belongs to an exact management endpoint, never to VPN health.
type tunnelNode struct {
	ID, Host string
	Port     int
}

const telegramRequests = 4

type transport struct {
	mu         sync.Mutex
	client     *http.Client
	slots      chan struct{}
	mode       string
	current    tunnelNode
	life       context.Context
	closeRoute context.CancelFunc
	store      *store.Store
	token      string
	nodes      func(context.Context) ([]tunnelNode, error)
	open       func(context.Context, tunnelNode) *http.Client
	next       int // monitor only: continue past slow candidates on the next tick
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

func newTransport(st *store.Store, token string, nodes func(context.Context) ([]tunnelNode, error)) *transport {
	api := nodesapi.New(st)
	t := &transport{store: st, token: token, nodes: nodes, mode: "checking", life: context.Background()}
	t.open = func(life context.Context, n tunnelNode) *http.Client {
		// Reuse TLS and SSH for polling. Never follow a redirect with bot data.
		tr := &http.Transport{IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 8 * time.Second, MaxConnsPerHost: telegramRequests}
		if n.ID == "" {
			tr.Proxy = http.ProxyFromEnvironment
		} else {
			// getMe shares idle SSH connections but must not queue behind long polls.
			tr.MaxConnsPerHost++
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != "api.telegram.org:443" || ctx.Err() != nil {
					return nil, errors.New("неверный адрес Telegram")
				}
				return api.TelegramConn(life, n.ID, n.Host, n.Port)
			}
		}
		return &http.Client{Transport: tr, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return t
}

func (t *transport) status() (string, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.life.Err() != nil {
		return "checking", ""
	}
	return t.mode, t.current.Host
}

type telegramBody struct {
	io.ReadCloser
	release func()
}

func (b *telegramBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.release()
	}
	return n, err
}

func (b *telegramBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

// Recheck before every API call (including uploads), not only before dialing.
// A failed POST may already have reached the API: never replay it here.
func (t *transport) do(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	c, n, life, closeRoute, slots := t.client, t.current, t.life, t.closeRoute, t.slots
	t.mu.Unlock()
	if life.Err() != nil || c == nil {
		return nil, errors.New("нет связи с Telegram")
	}
	var release func()
	if n.ID != "" {
		// Queue time counts against the same deadline as the HTTP exchange.
		var ctx context.Context
		var cancel context.CancelFunc
		if c.Timeout > 0 {
			ctx, cancel = context.WithTimeout(req.Context(), c.Timeout)
		} else {
			ctx, cancel = context.WithCancel(req.Context())
		}
		stop := context.AfterFunc(life, cancel)
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			stop()
			cancel()
			return nil, ctx.Err()
		}
		release = sync.OnceFunc(func() {
			stop()
			cancel()
			<-slots
		})
		if !t.store.NodeTrafficAllowed(ctx, n.ID, n.Host, n.Port) {
			if ctx.Err() == nil {
				closeRoute()
			}
			release()
			return nil, errors.New("нода недоступна для Telegram")
		}
		t.mu.Lock()
		current := t.slots == slots
		t.mu.Unlock()
		if !current || life.Err() != nil || ctx.Err() != nil {
			release()
			return nil, errors.New("нет связи с Telegram")
		}
		req = req.WithContext(ctx)
	}
	resp, err := c.Do(req)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, errors.New("ошибка подключения к Telegram")
	} // url.Error contains token
	if release != nil {
		resp.Body = &telegramBody{resp.Body, release}
	}
	return resp, nil
}

func (t *transport) start(parent context.Context) <-chan struct{} {
	ctx, cancel := context.WithCancel(parent)
	t.cancel = cancel
	ready := make(chan struct{})
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		started := false
		for ctx.Err() == nil {
			t.check(ctx)
			if !started && (t.mode == "direct" || t.mode == "tunnel") {
				close(ready)
				started = true
			}
			select {
			case <-ctx.Done():
				return
			case <-t.life.Done():
			case <-tick.C:
			}
		}
	}()
	return ready
}

func (t *transport) stop() {
	if t.cancel != nil {
		t.cancel()
	}
	t.wg.Wait()
	t.publish("offline", nil, tunnelNode{}, context.Background(), nil)
}

// The monitor is the only writer. A candidate is private until getMe succeeds.
func (t *transport) publish(mode string, c *http.Client, n tunnelNode, life context.Context, cancel context.CancelFunc) {
	t.mu.Lock()
	old, stop := t.client, t.closeRoute
	t.mode, t.client, t.current, t.life, t.closeRoute = mode, c, n, life, cancel
	t.slots = nil
	if n.ID != "" {
		t.slots = make(chan struct{}, telegramRequests)
	}
	t.mu.Unlock()
	if stop != nil {
		stop()
	}
	if old != nil {
		old.CloseIdleConnections()
	}
}

func (t *transport) probe(ctx context.Context, c *http.Client) string {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "POST", "https://api.telegram.org/bot"+t.token+"/getMe", nil)
	if err != nil {
		return "invalid_token"
	}
	resp, err := c.Do(r)
	if err != nil {
		return "offline"
	}
	defer resp.Body.Close()
	var me struct {
		OK     bool
		Error  int `json:"error_code"`
		Result struct {
			Bot      bool `json:"is_bot"`
			Username string
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	if err != nil || len(body) > 16384 || json.Unmarshal(body, &me) != nil {
		return "offline"
	}
	if !me.OK && resp.StatusCode == 401 && me.Error == 401 {
		return "invalid_token"
	}
	if resp.StatusCode != 200 || !me.OK || !me.Result.Bot || me.Result.Username == "" || ctx.Err() != nil {
		return "offline"
	}
	if t.store.GetSetting("tg_bot_username", "") != me.Result.Username {
		t.store.SetSetting("tg_bot_username", me.Result.Username)
	}
	return "ok"
}

func (t *transport) check(ctx context.Context) {
	var none tunnelNode
	direct := t.open(ctx, none)
	result := t.probe(ctx, direct)
	if result == "ok" {
		if t.mode == "direct" {
			direct.CloseIdleConnections()
		} else {
			t.publish("direct", direct, none, ctx, nil)
		}
		return
	}
	direct.CloseIdleConnections()
	if ctx.Err() != nil {
		return
	}
	if result != "invalid_token" {
		n := t.current
		if n.ID != "" && t.life.Err() == nil && t.store.NodeTrafficAllowed(ctx, n.ID, n.Host, n.Port) {
			result = t.probe(t.life, t.client)
			if result == "ok" && t.life.Err() == nil && t.store.NodeTrafficAllowed(ctx, n.ID, n.Host, n.Port) {
				return
			}
		}
	}
	t.publish("checking", nil, none, ctx, nil)
	if result != "invalid_token" {
		candidates, err := t.nodes(ctx)
		if err != nil {
			t.publish("nodes_error", nil, none, ctx, nil)
			return
		}
		result = "offline"
		if len(candidates) == 0 {
			result = "no_nodes"
		}
		for range min(len(candidates), 3) {
			if ctx.Err() != nil {
				return
			}
			i := t.next % len(candidates)
			n := candidates[i]
			t.next = (i + 1) % len(candidates)
			life, stop := t.store.NodeTrafficContext(ctx, n.ID)
			if !t.store.NodeTrafficAllowed(life, n.ID, n.Host, n.Port) {
				stop()
				continue
			}
			c := t.open(life, n)
			state := t.probe(life, c)
			if state == "ok" && life.Err() == nil && t.store.NodeTrafficAllowed(life, n.ID, n.Host, n.Port) {
				t.publish("tunnel", c, n, life, stop)
				return
			}
			stop()
			c.CloseIdleConnections()
			if state == "invalid_token" {
				result = state
				break
			}
		}
	}
	t.publish(result, nil, none, ctx, nil)
}
