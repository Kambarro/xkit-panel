package balancer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSyncAllRulesConcurrentAssignNoDeadlock(t *testing.T) {
	writeTestGeoFiles(t)
	s := testStore(t)
	if err := s.UpsertClient(testClient("client@example.com", "NL", 2)); err != nil {
		t.Fatal(err)
	}
	routingJSON := `{"domainStrategy":"AsIs","rules":[
		{"type":"field","inboundTag":["api-in"],"outboundTag":"api","ruleTag":"api"},
		{"type":"field","port":"0-65535","outboundTag":"direct"}]}`
	xc := startXrayAPI(t, routingJSON)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"routing":`+routingJSON+`}`), 0644); err != nil {
		t.Fatal(err)
	}
	oldPath := masterConfigPath
	masterConfigPath = cfgPath
	t.Cleanup(func() { masterConfigPath = oldPath })
	c := NewController(s, xc)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := make(chan struct{})
	errCh := make(chan error, 8)
	var wg sync.WaitGroup
	// Параллельные полный snapshot/replace и точечный Assign не должны
	// ни перезаписывать друг друга, ни рекурсивно брать rulesMu.
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 10 && ctx.Err() == nil; j++ {
				c.SyncRulesNow(ctx)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 10 && ctx.Err() == nil; j++ {
				if _, err := c.bal.Assign(ctx, "client@example.com", "NL", nil); err != nil {
					errCh <- fmt.Errorf("Assign: %w", err)
					return
				}
			}
		}()
	}
	close(start)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("SyncRulesNow + Assign не завершились: вероятен deadlock rulesMu")
	}
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
