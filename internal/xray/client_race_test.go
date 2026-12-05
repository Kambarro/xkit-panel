package xray

import (
	"sync"
	"testing"
)

// C-1: Reconnect подменяет conn/Routing/Handler/Stats — читатели (health-watch,
// балансировщик, API) не должны видеть полу-заменённое состояние.
func TestClientSwapRaceSafe(t *testing.T) {
	c := &Client{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				_ = c.ConnBroken()
				_ = c.rt()
				_ = c.hd()
				_ = c.st()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 2000; j++ {
			c.mu.Lock()
			c.conn = nil
			c.Routing, c.Handler, c.Stats = nil, nil, nil
			c.mu.Unlock()
		}
	}()
	wg.Wait()
}
