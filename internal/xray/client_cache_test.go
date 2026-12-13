package xray

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type freshnessStatsStub struct {
	statscmd.StatsServiceClient
	mu          sync.Mutex
	users       []string
	onlineCalls int
	value       int64
	statsCalls  int
}

func (s *freshnessStatsStub) GetAllOnlineUsers(context.Context, *statscmd.GetAllOnlineUsersRequest, ...grpc.CallOption) (*statscmd.GetAllOnlineUsersResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onlineCalls++
	return &statscmd.GetAllOnlineUsersResponse{Users: append([]string(nil), s.users...)}, nil
}

func TestOnlineUsersObservesImmediateOfflineTransition(t *testing.T) {
	stub := &freshnessStatsStub{users: []string{"user>>>client@example.com>>>online"}}
	client := &Client{Stats: stub}
	online, err := client.OnlineUsers(t.Context())
	if err != nil || len(online) != 1 || online[0] != "client@example.com" {
		t.Fatalf("initial online=%v, error=%v", online, err)
	}
	stub.mu.Lock()
	stub.users = nil
	stub.mu.Unlock()
	online, err = client.OnlineUsers(t.Context())
	if err != nil || len(online) != 0 {
		t.Fatalf("stale online users after disconnect: users=%v, error=%v", online, err)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if stub.onlineCalls != 2 {
		t.Fatalf("control-plane queries must observe live state: RPC calls=%d", stub.onlineCalls)
	}
}
func (s *freshnessStatsStub) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest, _ ...grpc.CallOption) (*statscmd.QueryStatsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statsCalls++
	value := s.value
	if req.Reset_ {
		s.value = 0
	}
	return &statscmd.QueryStatsResponse{Stat: []*statscmd.Stat{{Name: "fixture-counter", Value: value}}}, nil
}

func TestQueryStatsResetInvalidatesCachedCounters(t *testing.T) {
	stub := &freshnessStatsStub{value: 100}
	client := &Client{Stats: stub}
	first, err := client.QueryStats(t.Context(), "fixture", false)
	if err != nil || len(first) != 1 || first[0].Value != 100 {
		t.Fatalf("initial counters=%v error=%v", first, err)
	}
	if _, err = client.QueryStats(t.Context(), "fixture", true); err != nil {
		t.Fatal(err)
	}
	after, err := client.QueryStats(t.Context(), "fixture", false)
	if err != nil || len(after) != 1 || after[0].Value != 0 {
		t.Fatalf("reset returned cached pre-reset counters: %v error=%v", after, err)
	}
}
func TestQueryStatsResultsDoNotMutateSharedCache(t *testing.T) {
	client := &Client{Stats: &freshnessStatsStub{value: 100}}
	first, err := client.QueryStats(t.Context(), "fixture", false)
	if err != nil {
		t.Fatal(err)
	}
	first[0].Value = 999
	cached, err := client.QueryStats(t.Context(), "fixture", false)
	if err != nil {
		t.Fatal(err)
	}
	if cached[0].Value != 100 {
		t.Fatalf("caller mutated cached RPC result: %v", cached)
	}
	cached[0].Value = 888
	next, err := client.QueryStats(t.Context(), "fixture", false)
	if err != nil {
		t.Fatal(err)
	}
	if next[0].Value != 100 {
		t.Fatalf("cache-hit result is still shared: %v", next)
	}
}

type reconnectStatsServer struct {
	statscmd.UnimplementedStatsServiceServer
}

func (*reconnectStatsServer) QueryStats(context.Context, *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	return &statscmd.QueryStatsResponse{Stat: []*statscmd.Stat{{Name: "fixture-counter", Value: 321}}}, nil
}
func TestReconnectInvalidatesStatsCache(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(server, &reconnectStatsServer{})
	go server.Serve(listener)
	t.Cleanup(func() { server.Stop(); listener.Close() })
	client, err := Dial(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.statsCache = []*statscmd.Stat{{Name: "fixture-counter", Value: 100}}
	client.statsCachePat = "fixture"
	client.statsCacheAt = time.Now()
	if err = client.Reconnect(); err != nil {
		t.Fatal(err)
	}
	after, err := client.QueryStats(t.Context(), "fixture", false)
	if err != nil || len(after) != 1 || after[0].Value != 321 {
		t.Fatalf("cache survived reconnect: %v error=%v", after, err)
	}
}
