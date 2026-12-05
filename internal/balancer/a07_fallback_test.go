package balancer

// A-07 regression: при недоступном routingSnapshot syncAllRules НЕ выполняет
// destructive fallback (RemoveUserRule + AppendRules), который ставил per-user
// правила после catch-all. Live-набор сохраняется, пишется error event.

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/xray"
)

// TestSyncAllRulesNoDestructiveFallbackOnSnapshotError — masterConfigPath
// указывает на несуществующий файл → routingSnapshot падает. До фикса:
// RemoveUserRule + AppendRules (ShouldAppend=true) → per-user после catch-all.
// После фикса: live-набор нетронут, error event создан.
func TestSyncAllRulesNoDestructiveFallbackOnSnapshotError(t *testing.T) {
	s := testStore(t)
	// routing с catch-all (как solo-мастер).
	xc := startXrayAPI(t, `{"domainStrategy":"AsIs","rules":[{"type":"field","port":"0-65535","outboundTag":"direct"}]}`)
	c := NewController(s, xc)

	// добавим per-user правило в live xray (имитация действующего набора).
	if err := xc.AddUserRule(context.Background(), xray.UserRule{
		RuleTag: "c:user@test.ru:NL", Email: "user@test.ru", OutboundTag: "node-nl-1",
	}); err != nil {
		t.Fatalf("AddUserRule setup: %v", err)
	}
	before, err := xc.CountUserRules(context.Background())
	if err != nil {
		t.Fatalf("CountUserRules before: %v", err)
	}
	if before != 1 {
		t.Fatalf("setup: live user rules=%d want 1", before)
	}

	// клиент + назначение (нужно для сборки userPB, но fallback не должен
	// дойти до RemoveUserRule/AppendRules).
	s.UpsertClient(testClient("user@test.ru", "NL", 2))
	s.SetAssignment(storeAssignment("user@test.ru", "NL", "node-nl-1"))

	// ломаем routingSnapshot: masterConfigPath → несуществующий файл.
	old := masterConfigPath
	masterConfigPath = filepath.Join(t.TempDir(), "does-not-exist.json")
	t.Cleanup(func() { masterConfigPath = old })

	c.SyncRules(context.Background())

	// A-07: live-набор НЕ изменён — RemoveUserRule/AppendRules не звались.
	after, err := xc.CountUserRules(context.Background())
	if err != nil {
		t.Fatalf("CountUserRules after: %v", err)
	}
	if after != before {
		t.Fatalf("destructive fallback сработал: live user rules %d → %d (A-07 не исправлен)", before, after)
	}

	// error event создан.
	events, _ := s.RecentEvents(20)
	found := false
	for _, e := range events {
		if e["kind"] == "routing" && e["severity"] == "error" {
			found = true
		}
	}
	if !found {
		t.Fatal("routing/error event не создан при провале snapshot (A-07)")
	}
}
