package balancer

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/xray"
	routercmd "github.com/xtls/xray-core/app/router/command"
	"google.golang.org/grpc"
)

type blockingRoutingServer struct {
	routercmd.UnimplementedRoutingServiceServer
	release chan struct{}
}

func (s *blockingRoutingServer) AddRule(ctx context.Context, req *routercmd.AddRuleRequest) (*routercmd.AddRuleResponse, error) {
	select {
	case <-s.release:
		return &routercmd.AddRuleResponse{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestSyncRulesNoopWithoutXray(t *testing.T) {
	ctrl := NewController(testStore(t), nil)
	ctrl.SyncRulesNow(context.Background())
}

func TestControllerStartDoesNotWaitInitialRuleSync(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	block := &blockingRoutingServer{release: make(chan struct{})}
	routercmd.RegisterRoutingServiceServer(gs, block)
	go gs.Serve(ln)
	defer gs.Stop()
	var once sync.Once
	unblock := func() { once.Do(func() { close(block.release) }) }
	defer unblock()

	xc, err := xray.Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	oldPath := masterConfigPath
	masterConfigPath = t.TempDir() + "/missing.json"
	defer func() { masterConfigPath = oldPath }()
	ctrl := NewController(testStore(t), xc)
	started := make(chan struct{})
	go func() {
		ctrl.Start(context.Background())
		close(started)
	}()

	select {
	case <-started:
		ctrl.Stop()
	case <-time.After(250 * time.Millisecond):
		unblock()
		<-started
		ctrl.Stop()
		t.Fatal("Start ждёт первичный gRPC sync и задерживает открытие HTTP-порта")
	}
}
