package balancer

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	routercmd "github.com/xtls/xray-core/app/router/command"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Apply at the real server, then lose the reply. Compensation must use a fresh context.
type r09LostReply struct {
	routercmd.RoutingServiceClient
	calls       int
	cancel      context.CancelFunc
	failRestore bool
}

func (r *r09LostReply) AddRule(ctx context.Context, in *routercmd.AddRuleRequest, opts ...grpc.CallOption) (*routercmd.AddRuleResponse, error) {
	r.calls++
	if r.calls == 1 {
		if _, err := r.RoutingServiceClient.AddRule(ctx, in, opts...); err != nil {
			return nil, err
		}
		r.cancel()
		return nil, status.Error(codes.DeadlineExceeded, "synthetic reply lost after commit")
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("compensation used cancelled caller: %w", ctx.Err())
	}
	if r.failRestore {
		return nil, status.Error(codes.Unavailable, "synthetic compensation failure")
	}
	return r.RoutingServiceClient.AddRule(ctx, in, opts...)
}

func r09OldAssignment(t *testing.T) (*store.Store, *xray.Client, store.Assignment) {
	t.Helper()
	const routing = `{"rules":[{"type":"field","ruleTag":"c:review:DE","user":["review"],"outboundTag":"node-nl-1"},{"type":"field","ruleTag":"keep-domain","domain":["domain:keep.example"],"outboundTag":"node-us-1"},{"type":"field","port":"0-65535","outboundTag":"direct"}]}`
	r09Config(t, routing)
	st := testStore(t)
	xc := startXrayAPI(t, routing)
	if err := st.UpsertClient(testClient("review", "DE", 1)); err != nil {
		t.Fatal(err)
	}
	old := storeAssignment("review", "DE", "node-nl-1")
	if err := st.SetAssignment(old); err != nil {
		t.Fatal(err)
	}
	return st, xc, old
}

func r09AssertOldState(t *testing.T, st *store.Store, xc *xray.Client, old store.Assignment) {
	t.Helper()
	got, err := st.GetAssignment(old.Email, old.Country)
	if err != nil || got == nil || *got != old {
		t.Fatalf("DB changed after failure: %+v %v", got, err)
	}
	route, err := xc.TestRoute(t.Context(), "vless-reality", old.Email)
	if err != nil || route.GetOutboundTag() != old.NodeID {
		t.Fatalf("live route not restored: %+v %v", route, err)
	}
	rules, err := xc.ListRules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.RuleTag == "keep-domain" && r.Tag == "node-us-1" {
			return
		}
	}
	t.Fatal("unrelated domain rule lost")
}

func TestR09AssignRestoresAfterLostReply(t *testing.T) {
	st, xc, old := r09OldAssignment(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	real := xc.Routing
	fault := &r09LostReply{RoutingServiceClient: real, cancel: cancel}
	xc.Routing = fault
	if _, err := New(st, xc).Assign(ctx, old.Email, old.Country, nil); err == nil {
		t.Fatal("expected lost reply error")
	}
	if fault.calls != 2 {
		t.Fatalf("apply and compensation calls=%d want2", fault.calls)
	}
	xc.Routing = real
	r09AssertOldState(t, st, xc, old)
}

func TestR09AssignDBFailureRestoresLiveRouting(t *testing.T) {
	st, xc, old := r09OldAssignment(t)
	if _, err := st.DB().Exec(`CREATE TRIGGER r09_reject_assignment BEFORE UPDATE ON assignments BEGIN SELECT RAISE(FAIL,'synthetic DB assignment failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := New(st, xc).Assign(t.Context(), old.Email, old.Country, nil); err == nil {
		t.Fatal("expected injected DB failure")
	}
	r09AssertOldState(t, st, xc, old)
}

func TestR09AssignReportsCompensationFailure(t *testing.T) {
	st, xc, old := r09OldAssignment(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	real := xc.Routing
	xc.Routing = &r09LostReply{RoutingServiceClient: real, cancel: cancel, failRestore: true}
	_, err := New(st, xc).Assign(ctx, old.Email, old.Country, nil)
	if err == nil || !strings.Contains(err.Error(), "restore previous routing failed") {
		t.Fatalf("missing compensation error: %v", err)
	}
	got, e := st.GetAssignment(old.Email, old.Country)
	if e != nil || got == nil || *got != old {
		t.Fatalf("DB changed: %+v %v", got, e)
	}
	events, e := st.RecentEvents(20)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, ev := range events {
		if ev["kind"] == "routing" && ev["severity"] == "error" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing durable routing error event for failed compensation")
	}
}

func TestR09AssignPreservesBalancerAndSurvey(t *testing.T) {
	const routing = `{"balancers":[{"tag":"keep-balancer","selector":["node-"]}],"rules":[{"type":"field","ruleTag":"keep-domain","domain":["domain:keep.example"],"balancerTag":"keep-balancer"},{"type":"field","port":"0-65535","outboundTag":"direct"}]}`
	r09Config(t, routing)
	st := testStore(t)
	xc := startXrayAPI(t, routing)
	if err := st.UpsertClient(testClient("review", "NL", 2)); err != nil {
		t.Fatal(err)
	}
	parsed, err := xray.ParseRoutingConfig(`{"rules":[{"type":"field","ruleTag":"survey:review","user":["survey"],"outboundTag":"node-us-1"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	RegisterSurveyRule(parsed.Rule[0])
	defer UnregisterSurveyRule("survey:review")
	for i := 0; i < 2; i++ {
		if _, err := New(st, xc).Assign(t.Context(), "review", "NL", nil); err != nil {
			t.Fatal(err)
		}
	}
	rules, err := xc.ListRules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, r := range rules {
		counts[r.RuleTag]++
	}
	if counts["survey:review"] != 1 || counts["c:review:NL"] != 1 || counts["keep-domain"] != 1 {
		t.Fatalf("rules duplicated/lost: %+v", counts)
	}
}
