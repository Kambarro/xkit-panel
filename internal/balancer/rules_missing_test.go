package balancer

import (
	"context"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// reconcile-lite: RulesMissing должен лечить только реальную потерю правил,
// а не «законный ноль» (все клиенты/ноды выключены) — иначе каждые 30с
// запускается тяжёлый RestoreInbounds.
func TestRulesMissing(t *testing.T) {
	const routing = `{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}`

	t.Run("правил нет, клиент и нода включены → дрейф", func(t *testing.T) {
		s := testStore(t)
		xc := startXrayAPI(t, routing)
		c := NewController(s, xc)
		if err := s.UpsertNode(store.Node{ID: "node-nl-1", Name: "NL", Country: "NL", Health: "alive", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertClient(store.Client{Email: "c1", UUID: "u1", SubID: "s1", Country: "NL", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAssignment(store.Assignment{Email: "c1", Country: "NL", NodeID: "node-nl-1", RuleTag: "c:c1:NL", Status: "sticky"}); err != nil {
			t.Fatal(err)
		}
		if !c.RulesMissing(context.Background()) {
			t.Fatal("ожидался дрейф: назначение есть, per-user правил ноль")
		}
	})

	t.Run("клиент выключен → законный ноль, лечить нечего", func(t *testing.T) {
		s := testStore(t)
		xc := startXrayAPI(t, routing)
		c := NewController(s, xc)
		if err := s.UpsertNode(store.Node{ID: "node-nl-1", Name: "NL", Country: "NL", Health: "alive", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertClient(store.Client{Email: "c1", UUID: "u1", SubID: "s1", Country: "NL", Enabled: false}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAssignment(store.Assignment{Email: "c1", Country: "NL", NodeID: "node-nl-1", RuleTag: "c:c1:NL", Status: "sticky"}); err != nil {
			t.Fatal(err)
		}
		if c.RulesMissing(context.Background()) {
			t.Fatal("ложное срабатывание: клиент выключен, правил быть и не должно")
		}
	})

	t.Run("нода выключена, другие включены → нужен запрет до переноса", func(t *testing.T) {
		s := testStore(t)
		xc := startXrayAPI(t, routing)
		c := NewController(s, xc)
		if err := s.UpsertNode(store.Node{ID: "node-nl-1", Name: "NL", Country: "NL", Health: "alive", Enabled: false}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertClient(store.Client{Email: "c1", UUID: "u1", SubID: "s1", Country: "NL", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAssignment(store.Assignment{Email: "c1", Country: "NL", NodeID: "node-nl-1", RuleTag: "c:c1:NL", Status: "sticky"}); err != nil {
			t.Fatal(err)
		}
		if !c.RulesMissing(context.Background()) {
			t.Fatal("нельзя оставить общий direct вместо назначения")
		}
	})

	t.Run("нода выключена → законный ноль", func(t *testing.T) {
		s := testStore(t)
		c := NewController(s, startXrayAPI(t, routing))
		batchClient(t, s, "c1", "NL", "node-nl-1")
		if _, err := s.DB().Exec(`UPDATE nodes SET enabled=0`); err != nil {
			t.Fatal(err)
		}
		if c.RulesMissing(context.Background()) {
			t.Fatal("ложное срабатывание: все ноды выключены")
		}
	})
}
