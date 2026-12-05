package nodesapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
)

// AUDIT-2 (Blocker): DeleteNode без disable мог выбрать ту же ноду
// через PickNode (enabled=1) → assignment на удаляемую → DELETE падает на FK.
func TestDeleteNodeDisablesBeforeReassign(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// две ноды в одной стране; вторая будет удаляться
	n1 := store.Node{ID: "node-nl-a", Name: "A", Country: "NL", Host: "a.example",
		Port: 443, Health: "alive", Enabled: true}
	n2 := store.Node{ID: "node-nl-b", Name: "B", Country: "NL", Host: "b.example",
		Port: 443, Health: "alive", Enabled: true}
	if err := st.UpsertNode(n1); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(n2); err != nil {
		t.Fatal(err)
	}

	cl := store.Client{
		Email: "alice@xkit.local", UUID: "11111111-1111-4111-8111-111111111111",
		SubID: "sub", Country: "NL", Enabled: true,
	}
	if err := st.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAssignment(store.Assignment{
		Email: cl.Email, Country: "NL", NodeID: "node-nl-b", RuleTag: "c:alice:NL",
	}); err != nil {
		t.Fatal(err)
	}

	// controller с живым balancer
	bal := balancer.New(st, nil)
	a := NewDeps(Deps{
		Store:         st,
		XrayAvailable: func() bool { return true },
		PushAssignment: func(_ context.Context, email, country string) error {
			picked, err := bal.PickNode(country, nil)
			if err != nil {
				return err
			}
			if picked == nil {
				return balancer.ErrNoAliveNode
			}
			return st.SetAssignment(store.Assignment{Email: email, Country: country, NodeID: picked.ID, RuleTag: "c:" + email + ":" + country})
		},
	})

	w := httptest.NewRecorder()
	a.DeleteNode(w, httptest.NewRequest(http.MethodPost, "/api/nodes/delete",
		strings.NewReader(`{"id":"node-nl-b"}`)))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	// нода удалена
	var count int
	st.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=?`, "node-nl-b").Scan(&count)
	if count != 0 {
		t.Fatal("node not deleted")
	}

	// assignment должен быть переназначен на оставшуюся ноду, не на удалённую.
	asg, err := st.GetAssignment(cl.Email, "NL")
	if err != nil {
		t.Fatal(err)
	}
	if asg == nil {
		t.Fatal("assignment missing after successful reassignment")
	}
	if asg.NodeID != "node-nl-a" {
		t.Fatalf("expected assignment to node-nl-a, got %s", asg.NodeID)
	}
}

// Одиночная нода: удаление не должно падать на FK.
func TestDeleteSingleNodeNoFKError(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	n := store.Node{ID: "only-node", Name: "Only", Country: "NL", Host: "only.example",
		Port: 443, Health: "alive", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	cl := store.Client{
		Email: "bob@xkit.local", UUID: "22222222-2222-4222-8222-222222222222",
		SubID: "sub2", Country: "NL", Enabled: true,
	}
	if err := st.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAssignment(store.Assignment{
		Email: cl.Email, Country: "NL", NodeID: n.ID, RuleTag: "c:bob:NL",
	}); err != nil {
		t.Fatal(err)
	}

	// Последняя нода: при доступном Xray, но отсутствии альтернативы, assignment
	// удаляется для предусмотренного direct fallback.
	a := NewDeps(Deps{
		Store:         st,
		XrayAvailable: func() bool { return true },
		PushAssignment: func(context.Context, string, string) error {
			return balancer.ErrNoAliveNode
		},
	})

	w := httptest.NewRecorder()
	a.DeleteNode(w, httptest.NewRequest(http.MethodPost, "/api/nodes/delete",
		strings.NewReader(`{"id":"only-node"}`)))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	var count int
	st.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=?`, "only-node").Scan(&count)
	if count != 0 {
		t.Fatal("node not deleted")
	}
	if asg, _ := st.GetAssignment(cl.Email, "NL"); asg != nil {
		t.Fatalf("expected assignment cleared for direct fallback, got %+v", asg)
	}
}

func TestDeleteNodeDoesNotMutateWhenXrayUnavailable(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const nodeID = "node-nl-offline"
	const email = "offline@xkit.local"
	if err := st.UpsertNode(store.Node{ID: nodeID, Name: "offline", Country: "NL", Host: "node.example", Enabled: true, Health: "alive"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClient(store.Client{Email: email, UUID: "77777777-7777-4777-8777-777777777777", SubID: "offline", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAssignment(store.Assignment{Email: email, Country: "NL", NodeID: nodeID, RuleTag: "c:" + email + ":NL"}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false }})
	w := httptest.NewRecorder()
	a.DeleteNode(w, httptest.NewRequest(http.MethodPost, "/api/nodes/delete", strings.NewReader(`{"id":"`+nodeID+`"}`)))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d body=%s", w.Code, w.Body.String())
	}
	var enabled int
	if err := st.DB().QueryRow(`SELECT enabled FROM nodes WHERE id=?`, nodeID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 1 {
		t.Fatalf("node availability changed despite aborted delete: enabled=%d", enabled)
	}
	if asg, _ := st.GetAssignment(email, "NL"); asg == nil || asg.NodeID != nodeID {
		t.Fatalf("assignment changed despite aborted delete: %+v", asg)
	}
}

func TestDeleteNodeRestoresStateWhenReassignmentFails(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const nodeID = "node-nl-reassign-fails"
	const email = "reassign-fail@xkit.local"
	for _, n := range []store.Node{
		{ID: nodeID, Name: "target", Country: "NL", Host: "target.example", Enabled: true, Health: "alive"},
		{ID: "node-nl-survivor", Name: "survivor", Country: "NL", Host: "survivor.example", Enabled: true, Health: "alive"},
	} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertClient(store.Client{Email: email, UUID: "88888888-8888-4888-8888-888888888888", SubID: "reassign-fail", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAssignment(store.Assignment{Email: email, Country: "NL", NodeID: nodeID, RuleTag: "c:" + email + ":NL"}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{
		Store: st, XrayAvailable: func() bool { return true },
		PushAssignment: func(context.Context, string, string) error { return errors.New("temporary grpc failure") },
	})
	w := httptest.NewRecorder()
	a.DeleteNode(w, httptest.NewRequest(http.MethodPost, "/api/nodes/delete", strings.NewReader(`{"id":"`+nodeID+`"}`)))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d body=%s", w.Code, w.Body.String())
	}
	var enabled int
	if err := st.DB().QueryRow(`SELECT enabled FROM nodes WHERE id=?`, nodeID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 1 {
		t.Fatalf("failed delete left node disabled: enabled=%d", enabled)
	}
	if asg, _ := st.GetAssignment(email, "NL"); asg == nil || asg.NodeID != nodeID {
		t.Fatalf("failed delete lost the original assignment: %+v", asg)
	}
}
