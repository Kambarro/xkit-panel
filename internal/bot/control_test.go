package bot

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func controlButton(t *testing.T, v controlView, prefix string) string {
	t.Helper()
	for _, row := range v.rows {
		for _, b := range row {
			if strings.HasPrefix(b[1], prefix) {
				return strings.TrimPrefix(b[1], "op:")
			}
		}
	}
	t.Fatalf("нет %s: %v", prefix, v)
	return ""
}
func TestControlToggleConfirm(t *testing.T) {
	b, st := newTestBot(t, "")
	n := store.Node{ID: "test-node", Name: "west", Host: "192.0.2.4", Health: "alive", Tunnel: "ws-tls", Port: 8443, TunnelCfg: "{}"}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	calls := 0
	b.SetControl(&Control{Toggle: func(ctx context.Context, n store.Node) bool { calls++; return !n.Enabled }})
	v := b.controlPage(ctx, "node:"+n.ID)
	prompt := b.controlPage(ctx, controlButton(t, v, "op:toggle:"))
	goKey := controlButton(t, prompt, "op:next:")
	b.controlPage(ctx, controlButton(t, prompt, "op:cancel:"))
	b.controlPage(ctx, goKey)
	b.wg.Wait()
	if calls != 0 {
		t.Fatal("cancelled operation ran")
	}
	prompt = b.controlPage(ctx, "toggle:"+n.ID)
	goKey = controlButton(t, prompt, "op:next:")
	pending := b.controlPage(ctx, goKey)
	b.wg.Wait()
	v = b.controlPage(ctx, controlButton(t, pending, "op:status:"))
	b.controlPage(ctx, goKey)
	b.wg.Wait()
	if calls != 1 || !strings.Contains(v.text, "включена") {
		t.Fatal(calls, v)
	}
}

func TestControlCards(t *testing.T) {
	b, st := newTestBot(t, "")
	b.tr.client = &http.Client{Transport: new(privacyRecorder)}
	n := store.Node{ID: "off", Name: "West & East", Host: "192.0.2.1", Country: "DE", Port: 8443, SSHPort: 22331, Tunnel: "ws-tls", TunnelCfg: `{"secret":"NEVER"}`, Health: "alive"}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	list := b.controlPage(ctx, "nodes")
	controlButton(t, list, "op:node:off")
	if !strings.Contains(kb(list.rows), "выкл") {
		t.Fatal(list)
	}
	controlButton(t, b.controlPage(ctx, "node:off"), "nx:off")
	if err := st.UpsertAWGCascade(store.AWGCascade{NodeID: n.ID, Enabled: true, Port: 51821}); err != nil {
		t.Fatal(err)
	}
	b.SetControl(&Control{Toggle: func(context.Context, store.Node) bool { return false }})
	card := b.controlPage(ctx, "node:off")
	if !strings.Contains(card.text, "51821") || strings.Contains(kb(card.rows), "op:toggle:") {
		t.Fatal("wrong active cascade", card)
	}
	b.controlMenu(ctx, 999, "node:off")
	for _, s := range []string{"West &amp; East", "8443", "22331", "VPN", "SSH", "бессрочно"} {
		if !strings.Contains(b.lastText, s) {
			t.Fatal(s, b.lastText)
		}
	}
	if strings.Contains(b.lastText+b.lastKB, "NEVER") || strings.Contains(b.lastText, "alive") {
		t.Fatal(b.lastText)
	}
	b.lastText = ""
	b.controlMenu(ctx, 1, "nodes")
	if b.lastText != "" {
		t.Fatal("wrong chat")
	}
}

func TestControlDiagnostics(t *testing.T) {
	b, st := newTestBot(t, "")
	n := store.Node{ID: "node", Name: "west", Host: "192.0.2.4", Health: "down", Tunnel: "ws-tls", Port: 8443, TunnelCfg: "{}", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	cancelled := make(chan struct{})
	b.SetControl(&Control{Check: func(context.Context, store.Node) (nodesapi.SSHState, time.Duration, bool, error) {
		return nodesapi.SSHState{Status: "available", CheckedAt: time.Now().Unix()}, 0, false, nil
	}, Compare: func(ctx context.Context, n store.Node) nodesapi.SurveyReport {
		close(cancelled)
		<-ctx.Done()
		return nodesapi.SurveyReport{}
	}})
	v := b.controlPage(t.Context(), "node:"+n.ID)
	pending := b.controlPage(t.Context(), controlButton(t, v, "op:check:"))
	b.wg.Wait()
	result := b.controlPage(t.Context(), controlButton(t, pending, "op:status:"))
	if !strings.Contains(result.text, "SSH: доступен") || !strings.Contains(result.text, "не подтверждена") {
		t.Fatal(result)
	}
	pending = b.controlPage(t.Context(), controlButton(t, v, "op:survey:"))
	<-cancelled
	b.controlPage(t.Context(), controlButton(t, pending, "op:cancel:"))
	b.wg.Wait()
	if b.controlPage(t.Context(), controlButton(t, pending, "op:status:")).text != "" {
		t.Fatal("late status")
	}

}

func TestControlPlan(t *testing.T) {
	b, _ := newTestBot(t, "")
	n := store.Node{ID: "A", Name: "west", Tunnel: "ws-tls", Enabled: true, Port: 443}
	b.SetControl(&Control{Compare: func(context.Context, store.Node) nodesapi.SurveyReport {
		return nodesapi.SurveyReport{Done: true, Isolated: true, NodeID: n.ID, Original: n.Tunnel, Results: []nodesapi.SurveyResult{{Transport: "tcp-reality", Family: "ipv4", OK: true}, {Transport: "awg", OK: true}, {Transport: "hysteria2", Skipped: true}}}
	}})
	calls := 0
	plan := nodesapi.TransportPlan{ID: n.ID, Transport: "tcp-reality", OriginalPort: n.Port, Port: 8443, Revision: strings.Repeat("a", 64), Applicable: true}
	b.control.Plan = func(ctx context.Context, n store.Node, tr string) nodesapi.TransportPlan { return plan }
	b.control.Apply = func(ctx context.Context, n store.Node, p nodesapi.TransportPlan) bool { calls++; return p == plan }
	ctx := t.Context()
	v := b.controlCompare(ctx, n)
	if len(v.choices) != 1 {
		t.Fatal("no verified selection", v)
	}
	poll := func(v controlView) controlView {
		pending := b.controlPage(ctx, controlButton(t, v, "op:next:"))
		b.wg.Wait()
		return b.controlPage(ctx, controlButton(t, pending, "op:status:"))
	}
	preview := poll(b.controlOffer(v))
	if calls != 0 || !strings.Contains(preview.text, "8443/tcp") {
		t.Fatal(preview)
	}
	key := controlButton(t, preview, "op:next:")
	result := poll(preview)
	b.controlPage(ctx, key)
	b.wg.Wait()
	if calls != 1 || !strings.Contains(result.text, "применено") {
		t.Fatal(calls, result)
	}
	plan.Shared443 = true
	if len(b.controlPlan(ctx, n, "tcp-reality").choices) > 0 {
		t.Fatal("shared port")
	}
	plan.Shared443 = false
	preview = poll(b.controlOffer(v))
	b.operation.until = time.Now().Add(-time.Second)
	b.controlPage(ctx, controlButton(t, preview, "op:next:"))
	b.wg.Wait()
	if calls != 1 {
		t.Fatal("stale plan")
	}

}

func TestControlDoctor(t *testing.T) {
	b, _ := newTestBot(t, "")
	ctx := t.Context()
	c := doctorapi.Check{Name: "west: Xray", Status: "error", Fixable: true, NodeID: "N", Code: "xray", Key: "exact", Detail: "secret"}
	bad := c
	bad.Code = "agent"
	bad.Key = "forbidden"
	calls := 0
	b.SetControl(&Control{Doctor: func(context.Context, bool) (int64, []doctorapi.Check) {
		return time.Now().Unix(), []doctorapi.Check{bad, c}
	}, Fix: func(_ context.Context, want doctorapi.Check) bool { calls++; return want == c }})
	v := b.controlPage(ctx, "doctor")
	controlButton(t, v, "op:diagnose")
	if strings.Contains(v.text+kb(v.rows), "secret") || strings.Contains(kb(v.rows), "forbidden") || len(b.controlPage(ctx, "fix:forbidden").choices) > 0 {
		t.Fatal(v)
	}
	confirm := b.controlPage(ctx, controlButton(t, v, "op:fix:"))
	if calls != 0 {
		t.Fatal("automatic repair")
	}
	pending := b.controlPage(ctx, controlButton(t, confirm, "op:next:"))
	b.wg.Wait()
	result := b.controlPage(ctx, controlButton(t, pending, "op:status:"))
	if calls != 1 || !strings.Contains(result.text, "Агент подтвердил") {
		t.Fatal(calls, result)
	}

}
