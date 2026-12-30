package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/net/idna"
)

// Webhook-уведомления (P1 #14, Remnawave/Marzban webhook с подписью + ретраи).
// УРОК (panels-research): интеграции — свой бот магазина, Uptime-Kuma, биллинг.
// Панель шлёт POST JSON на webhook_url с HMAC-SHA256 подписью в заголовке X-XKIT-Signature.
// События фильтруются по webhook_events (CSV kind'ов, пусто = все). Ретраи 3× с backoff.
// Асинхронно (не блокирует control loop), ошибки не глушатся — пишутся в events.

type Webhook struct {
	store  *store.Store
	client *http.Client
	queue  chan delivery
	once   sync.Once
}

type payload struct {
	Event     string `json:"event"`
	Severity  string `json:"severity"`
	Message   string `json:"message"`
	Meta      string `json:"meta,omitempty"`
	Timestamp int64  `json:"timestamp"`
}

func NewWebhook(s *store.Store) *Webhook {
	return &Webhook{
		store: s,
		client: &http.Client{Timeout: 10 * time.Second,
			// A redirect could forward the signed body to a different recipient.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		queue: make(chan delivery, 256),
	}
}

// Start запускает воркер отправки (один раз).
func (w *Webhook) Start() {
	w.once.Do(func() {
		go w.worker()
	})
}

type delivery struct {
	payload
	settings store.WebhookSettings
}

var webhookHost = idna.New(idna.MapForLookup(), idna.VerifyDNSLength(true))

// Only a literal loopback address can receive unencrypted requests.
func ValidWebhookURL(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(address, "#\\") || strings.IndexFunc(address, unicode.IsSpace) >= 0 || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		_, err = webhookHost.ToASCII(u.Hostname())
		return u.Scheme == "https" && err == nil
	}
	if ip.Zone() != "" || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && ip.IsLoopback()
}

func matches(events, kind string) bool {
	if events == "" {
		return true
	}
	for _, code := range strings.Split(events, ",") {
		if k := strings.TrimSpace(code); k == kind || k == "*" {
			return true
		}
	}
	return false
}

// Emit never waits for the receiver.
func (w *Webhook) Emit(kind, severity, message, meta string) {
	c, err := w.store.WebhookSettings()
	if err != nil || c.URL == "" || !matches(c.Events, kind) {
		return
	}
	// Local rollback snapshots include credentials; API audit paths can include the panel prefix.
	if strings.Contains(meta, `"rollback"`) || strings.HasPrefix(kind, "api_key_") {
		meta = "{}"
	}
	p := payload{Event: kind, Severity: severity, Message: message, Meta: meta, Timestamp: time.Now().Unix()}
	select {
	case w.queue <- delivery{p, c}:
	default:
		w.store.AddEvent("webhook", "warn", "очередь уведомлений по HTTP заполнена, пропущено событие: "+kind, "{}")
	}
}

func (w *Webhook) worker() {
	for d := range w.queue {
		w.send(d)
	}
}

func (w *Webhook) send(d delivery) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(1<<(attempt-1)) * time.Second)
		}
		c, err := w.store.WebhookSettings()
		if err != nil || c.URL != d.settings.URL || c.Secret != d.settings.Secret || !matches(c.Events, d.Event) {
			return
		}
		if lastErr = w.post(c, d.payload); lastErr == nil {
			return
		}
	}
	w.store.AddEvent("webhook", "error", fmt.Sprintf("не удалось доставить уведомление по HTTP за 3 попытки: %v", lastErr), "{}")
}

var ErrWebhookAddress = errors.New("не указан или неверен адрес для уведомлений по HTTP")

// Never return transport errors: they can contain credentials from the URL.
func (w *Webhook) post(c store.WebhookSettings, p payload) error {
	if !ValidWebhookURL(c.URL) {
		return ErrWebhookAddress
	}
	body, err := json.Marshal(p)
	if err != nil {
		return errors.New("не удалось подготовить уведомление")
	}
	req, err := http.NewRequest(http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return ErrWebhookAddress
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "XKIT-Panel-Webhook/1.0")
	if c.Secret != "" {
		mac := hmac.New(sha256.New, []byte(c.Secret))
		mac.Write(body)
		req.Header.Set("X-XKIT-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return errors.New("нет ответа от получателя")
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// Test bypasses both the event filter and the retry queue. One click, one POST.
func (w *Webhook) Test() error {
	c, err := w.store.WebhookSettings()
	if err != nil {
		return errors.New("не удалось прочитать настройки уведомлений")
	}
	return w.post(c, payload{Event: "webhook_test", Severity: "ok", Message: "Тестовое событие XKIT Panel", Meta: "{}", Timestamp: time.Now().Unix()})
}
