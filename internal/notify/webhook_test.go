package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func webhookFixture(t *testing.T, address, filter string) *Webhook {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for k, v := range map[string]string{"webhook_url": address, "webhook_secret": "private-key", "webhook_events": filter} {
		if err = st.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	w := NewWebhook(st)
	st.EventHook = w.Emit
	return w
}

func TestWebhookDirectTest(t *testing.T) {
	var count, status atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.URL.Path != "/private-path" {
			t.Error("followed redirect")
			return
		}
		b, err := io.ReadAll(r.Body)
		var p payload
		if err != nil || json.Unmarshal(b, &p) != nil || p.Event != "webhook_test" || r.Method != "POST" || strings.Contains(string(b), "private-") {
			t.Error("wrong test payload")
		}
		mac := hmac.New(sha256.New, []byte("private-key"))
		mac.Write(b)
		if r.Header.Get("X-XKIT-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Error("wrong signature")
		}
		w.Header().Set("Location", "/unexpected")
		w.WriteHeader(int(status.Load()))
		io.WriteString(w, "private-response")
	}))
	defer target.Close()
	hook := webhookFixture(t, target.URL+"/private-path?key=private-query", "client,nodes")
	for _, code := range []int32{200, 204, 299, 300, 307, 403, 503} {
		status.Store(code)
		count.Store(0)
		err := hook.Test()
		if (err == nil) != (code < 300) || count.Load() != 1 || len(hook.queue) != 0 {
			t.Errorf("HTTP %d: success=%t, attempts=%d", code, err == nil, count.Load())
		}
		if err != nil && strings.Contains(err.Error(), "private-") {
			t.Error("sensitive delivery error")
		}
	}
	target.Close()
	if err := hook.Test(); err == nil || strings.Contains(err.Error(), "private-") {
		t.Error("false receipt or URL exposed on refused connection")
	}
}

func TestWebhookFilterAndDestinationChange(t *testing.T) {
	var count atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count.Add(1) }))
	defer target.Close()
	hook := webhookFixture(t, target.URL+"/old", "client,nodes")
	emit := func(kind string) {
		if err := hook.store.AddEvent(kind, "ok", "lab", `{"rollback":{"before":{"uuid":"private-value"}}}`); err != nil {
			t.Fatal(err)
		}
	}
	emit("client_created")
	emit("node_down")
	if len(hook.queue) != 0 {
		t.Fatal("legacy filter broadened")
	}
	if err := hook.store.SetSetting("webhook_events", "client_created, node_down"); err != nil {
		t.Fatal(err)
	}
	emit("client_created")
	emit("node_down")
	emit("client")
	emit("webhook_config")
	if len(hook.queue) != 2 {
		t.Fatal("wrong exact filter")
	}
	p := <-hook.queue
	if strings.Contains(p.Meta, "private-") {
		t.Error("rollback data left in queue")
	}
	if err := hook.store.SetSetting("webhook_url", target.URL+"/new"); err != nil {
		t.Fatal(err)
	}
	hook.send(p)
	if count.Load() != 0 {
		t.Error("old queue delivered to new recipient")
	}
}
func TestWebhookAddress(t *testing.T) {
	for _, address := range []string{"https://[bad]/", "https://bad..host/", "https://host:0", `https://host\bad/`, "https://169.254.169.254/", "https://[fe80::1]/", "https://host:443:444/", "https://bad_host/"} {
		if ValidWebhookURL(address) {
			t.Errorf("accepted invalid address %q", address)
		}
	}
	for _, address := range []string{"https://example.invalid:443/hook?q=ok", "http://127.0.0.1:8080/", "http://[::1]:8080/"} {
		if !ValidWebhookURL(address) {
			t.Errorf("rejected valid address %q", address)
		}
	}
}
func TestWebhookWorkerRetriesWithoutLeaking(t *testing.T) {
	var attempts atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		var p payload
		if json.NewDecoder(r.Body).Decode(&p) != nil || p.Event != "api_key_used" || p.Meta != "{}" {
			t.Error("unexpected payload or API path exposed")
		}
		http.Error(w, "private-body", 503)
	}))
	defer target.Close()
	hook := webhookFixture(t, target.URL+"/private-path?key=private-query", "*")
	if err := hook.store.AddEvent("api_key_used", "info", "lab", `{"path":"/private-panel"}`); err != nil {
		t.Fatal(err)
	}
	if len(hook.queue) != 1 {
		t.Fatal("wildcard did not accept event")
	}
	hook.send(<-hook.queue)
	var message string
	if err := hook.store.DB().QueryRow(`SELECT message FROM events WHERE kind='webhook'`).Scan(&message); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 3 || len(hook.queue) != 0 || strings.Contains(message, "private-") || !strings.Contains(message, "503") {
		t.Error("wrong retry count, recursion or sensitive delivery log")
	}
}
