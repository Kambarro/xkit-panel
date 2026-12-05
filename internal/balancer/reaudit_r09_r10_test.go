package balancer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func r09Config(t *testing.T, routingJSON string) {
	t.Helper()
	old := masterConfigPath
	masterConfigPath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { masterConfigPath = old })
	if err := os.WriteFile(masterConfigPath, []byte(`{"routing":`+routingJSON+`}`), 0600); err != nil {
		t.Fatal(err)
	}
}

type r09FailAdd struct {
	routercmd.RoutingServiceClient
	calls   int
	removes int
}

func (r *r09FailAdd) AddRule(context.Context, *routercmd.AddRuleRequest, ...grpc.CallOption) (*routercmd.AddRuleResponse, error) {
	r.calls++
	return nil, status.Error(codes.Unavailable, "synthetic AddRule failure")
}
func (r *r09FailAdd) RemoveRule(ctx context.Context, in *routercmd.RemoveRuleRequest, opts ...grpc.CallOption) (*routercmd.RemoveRuleResponse, error) {
	r.removes++
	return r.RoutingServiceClient.RemoveRule(ctx, in, opts...)
}

func TestR09AssignFailurePreservesLiveRule(t *testing.T) {
	const routingJSON = `{"rules":[{"type":"field","ruleTag":"c:review:NL","user":["review"],"outboundTag":"node-nl-1"},{"type":"field","port":"0-65535","outboundTag":"direct"}]}`
	r09Config(t, routingJSON)
	st := testStore(t)
	xc := startXrayAPI(t, routingJSON)
	if err := st.UpsertClient(testClient("review", "NL", 2)); err != nil {
		t.Fatal(err)
	}
	old := storeAssignment("review", "NL", "node-nl-1")
	if err := st.SetAssignment(old); err != nil {
		t.Fatal(err)
	}
	real := xc.Routing
	fault := &r09FailAdd{RoutingServiceClient: real}
	xc.Routing = fault
	if _, err := New(st, xc).Assign(t.Context(), old.Email, old.Country, nil); err == nil {
		t.Fatal("expected injected failure")
	}
	if fault.calls == 0 {
		t.Fatal("test did not reach AddRule failure injection")
	}
	rules, err := real.ListRule(t.Context(), &routercmd.ListRuleRequest{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules.Rules {
		if r.RuleTag == old.RuleTag && r.Tag == old.NodeID {
			found = true
		}
	}
	if !found {
		t.Error("Assign removed healthy old rule on transport failure")
	}
	if fault.removes != 0 {
		t.Errorf("destructive RemoveRule called %d times", fault.removes)
	}
	got, err := st.GetAssignment(old.Email, old.Country)
	if err != nil || got == nil || *got != old {
		t.Fatalf("assignment changed on failure: %+v %v", got, err)
	}
}

func TestR09AssignAppliesBeforeCatchAll(t *testing.T) {
	for _, fallback := range []string{`"port":"0-65535"`, `"network":"tcp,udp"`} {
		t.Run(fallback, func(t *testing.T) {
			routingJSON := fmt.Sprintf(`{"rules":[{"type":"field",%s,"outboundTag":"direct"}]}`, fallback)
			r09Config(t, routingJSON)
			st := testStore(t)
			xc := startXrayAPI(t, routingJSON)
			if err := st.UpsertClient(testClient("review", "NL", 2)); err != nil {
				t.Fatal(err)
			}
			if _, err := New(st, xc).Assign(t.Context(), "review", "NL", nil); err != nil {
				t.Fatal(err)
			}
			got, err := xc.Routing.TestRoute(t.Context(), &routercmd.TestRouteRequest{RoutingContext: &routercmd.RoutingContext{InboundTag: "vless-reality", User: "review", Network: xnet.Network_TCP, TargetPort: 443}})
			if err != nil {
				t.Fatal(err)
			}
			if got.GetOutboundTag() != "node-nl-1" {
				t.Fatalf("route=%q, want assigned node (rule must precede catch-all)", got.GetOutboundTag())
			}
		})
	}
}
