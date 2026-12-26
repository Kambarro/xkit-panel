package balancer

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	routercmd "github.com/xtls/xray-core/app/router/command"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type batchCounter struct {
	routercmd.RoutingServiceClient
	calls      int
	afterApply func()
}

func (r *batchCounter) AddRule(ctx context.Context, req *routercmd.AddRuleRequest, opts ...grpc.CallOption) (*routercmd.AddRuleResponse, error) {
	r.calls++
	v, err := r.RoutingServiceClient.AddRule(ctx, req, opts...)
	if err == nil && r.afterApply != nil {
		f := r.afterApply
		r.afterApply = nil
		f()
	}
	return v, err
}

type batchStats struct {
	statscmd.StatsServiceClient
	read func() ([]string, error)
}

func (s batchStats) GetAllOnlineUsers(context.Context, *statscmd.GetAllOnlineUsersRequest, ...grpc.CallOption) (*statscmd.GetAllOnlineUsersResponse, error) {
	u, e := s.read()
	return &statscmd.GetAllOnlineUsersResponse{Users: u}, e
}

func TestOfflineAssignmentsOneBatchNoReservation(t *testing.T) {
	s, c, rpc := batchFixture(t)
	if _, err := s.DB().Exec(`UPDATE nodes SET capacity=1`); err != nil {
		t.Fatal(err)
	}
	for i := range 13 {
		if err := s.UpsertClient(testClient(fmt.Sprintf("offline%d", i), "DE", 1)); err != nil {
			t.Fatal(err)
		}
	}
	for tick := range 3 {
		c.reevaluate(t.Context())
		counts, err := s.CurrentClientsByNode()
		if err != nil || counts["node-de-1"] != 13 || rpc.calls != 1 {
			t.Fatalf("tick %d: assignments=%v replacements=%d err=%v", tick, counts, rpc.calls, err)
		}
	}
}
func TestRepeatedPushFreezesConnectedOrUnknown(t *testing.T) {
	s, c, _ := batchFixture(t)
	xc := c.xray
	if err := s.UpsertClient(testClient("active", "DE", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PushAssignment(t.Context(), "active", "DE"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`UPDATE nodes SET capacity=1 WHERE id='node-de-1'`); err != nil {
		t.Fatal(err)
	}
	for _, unknown := range []bool{false, true} {
		xc.Stats = batchStats{read: func() ([]string, error) {
			if unknown {
				return nil, fmt.Errorf("unavailable")
			}
			return []string{"active"}, nil
		}}
		got, err := c.PushAssignment(t.Context(), "active", "DE")
		if err != nil || got.NodeID != "node-de-1" {
			t.Fatalf("unknown=%v got=%+v err=%v", unknown, got, err)
		}
	}
}
func batchFixture(t *testing.T) (*store.Store, *Controller, *batchCounter) {
	t.Helper()
	writeTestGeoFiles(t)
	s := testStore(t)
	const routing = `{"rules":[{"type":"field","port":"0-65535","outboundTag":"direct"}]}`
	r09Config(t, routing)
	xc := startXrayAPI(t, routing)
	counter := &batchCounter{RoutingServiceClient: xc.Routing}
	xc.Routing = counter
	xc.Stats = batchStats{read: func() ([]string, error) { return nil, nil }}
	return s, NewController(s, xc), counter
}
func batchClient(t *testing.T, s *store.Store, email, country, node string) {
	t.Helper()
	if err := s.UpsertClient(testClient(email, country, 1)); err != nil {
		t.Fatal(err)
	}
	if node != "" {
		if err := s.SetAssignment(storeAssignment(email, country, node)); err != nil {
			t.Fatal(err)
		}
	}
}
func checkNode(t *testing.T, s *store.Store, email, country, want string) {
	t.Helper()
	a, err := s.GetAssignment(email, country)
	if err != nil || a == nil || a.NodeID != want {
		t.Fatalf("%s got=%v want=%s err=%v", email, a, want, err)
	}
}
func TestBatchFailoverProjectsOnlyActiveTransfers(t *testing.T) {
	s, c, rpc := batchFixture(t)
	if _, err := s.DB().Exec(`UPDATE nodes SET capacity=1`); err != nil {
		t.Fatal(err)
	}
	var users []string
	for i := range 5 {
		email := fmt.Sprint(i)
		users = append(users, email)
		batchClient(t, s, email, "DE", "node-nl-1")
	}
	for _, email := range []string{"idle-a", "idle-b"} {
		batchClient(t, s, email, "DE", "node-nl-1")
	}
	c.xray.Stats = batchStats{read: func() ([]string, error) { return users, nil }}
	if err := s.SetNodeHealth("node-nl-1", "down", 3); err != nil {
		t.Fatal(err)
	}
	n, err := c.bal.FailoverNode(t.Context(), "node-nl-1", nil)
	if n != 7 || err != nil || rpc.calls != 1 {
		t.Fatalf("moved=%d rpc=%d err=%v", n, rpc.calls, err)
	}
	online, err := ReadOnline(t.Context(), c.xray)
	if err != nil {
		t.Fatal(err)
	}
	load, err := OnlineLoads(s, online)
	if err != nil || load["node-de-1"].Clients != 3 || load["node-de-2"].Clients != 2 {
		t.Fatalf("loads=%v err=%v", load, err)
	}
	for _, email := range []string{"idle-a", "idle-b"} {
		checkNode(t, s, email, "DE", "node-de-2")
	}
	n, err = c.bal.FailoverNode(t.Context(), "node-nl-1", nil)
	if err != nil || n != 0 || rpc.calls != 1 {
		t.Fatalf("repeat moved=%d rpc=%d err=%v", n, rpc.calls, err)
	}
}
func TestBatchCommitFailureRestoresEveryLayer(t *testing.T) {
	s, c, rpc := batchFixture(t)
	for _, email := range []string{"a", "z"} {
		batchClient(t, s, email, "DE", "node-nl-1")
	}
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := mustRead(t, masterConfigPath)
	rpc.calls = 0
	if _, err := s.DB().Exec(`CREATE TRIGGER reject_tail BEFORE UPDATE ON assignments WHEN NEW.email='z' BEGIN SELECT RAISE(FAIL,'tail'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNodeHealth("node-nl-1", "down", 3); err != nil {
		t.Fatal(err)
	}
	n, err := c.bal.FailoverNode(t.Context(), "node-nl-1", nil)
	if n != 0 || err == nil || rpc.calls != 2 {
		t.Fatalf("moved=%d rpc=%d err=%v", n, rpc.calls, err)
	}
	if before != mustRead(t, masterConfigPath) {
		t.Fatal("config not restored byte-for-byte")
	}
	for _, email := range []string{"a", "z"} {
		checkNode(t, s, email, "DE", "node-nl-1")
		if got := baseRoute(t, c.xray, email); got != "node-nl-1" {
			t.Fatalf("%s -> %s", email, got)
		}
	}
}
func TestRecheckAfterConfigWriterWait(t *testing.T) {
	s, c, rpc := batchFixture(t)
	batchClient(t, s, "reconnect", "DE", "node-de-2")
	arrived := make(chan struct{})
	release := make(chan struct{})
	calls := 0
	c.xray.Stats = batchStats{read: func() ([]string, error) {
		calls++
		if calls == 1 {
			close(arrived)
			<-release
			return nil, nil
		}
		return []string{"reconnect"}, nil
	}}
	done := make(chan struct{})
	LockMasterConfig()
	go func() { defer close(done); c.reevaluate(t.Context()) }()
	<-arrived
	close(release)
	UnlockMasterConfig()
	<-done
	checkNode(t, s, "reconnect", "DE", "node-de-2")
	if rpc.calls != 0 || calls < 2 {
		t.Fatalf("replace=%d stats=%d", rpc.calls, calls)
	}
}
func TestManagedPeerWithoutFlowsDoesNotFreezeAssignment(t *testing.T) {
	st, c, rpc := batchFixture(t)
	batchClient(t, st, "peer", "DE", "node-de-2")
	if _, err := st.DB().Exec(`UPDATE awg_server SET enabled=1,managed=1`); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAWGPeer(store.AWGPeer{Email: "peer", Address: "10.0.0.2/32", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	c.reevaluate(t.Context())
	checkNode(t, st, "peer", "DE", "node-de-1")
	if rpc.calls != 1 {
		t.Fatalf("count=%d", rpc.calls)
	}
}

func TestAWGPeerAbsentFromStatsUnknown(t *testing.T) {
	s, c, rpc := batchFixture(t)
	batchClient(t, s, "peer", "DE", "node-de-2")
	if _, err := s.DB().Exec(`UPDATE awg_server SET enabled=1`); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAWGPeer(store.AWGPeer{Email: "peer", Address: "10.0.0.2", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	c.reevaluate(t.Context())
	checkNode(t, s, "peer", "DE", "node-de-2")
	if rpc.calls != 0 {
		t.Fatal("moved unobserved AWG peer")
	}
}
func TestReevaluationAbortsOnUnreadablePolicy(t *testing.T) {
	s, c, rpc := batchFixture(t)
	batchClient(t, s, "stay", "DE", "node-de-2")
	if _, err := s.DB().Exec(`ALTER TABLE settings RENAME TO inaccessible`); err != nil {
		t.Fatal(err)
	}
	c.reevaluate(t.Context())
	checkNode(t, s, "stay", "DE", "node-de-2")
	if rpc.calls != 0 {
		t.Fatal("routing changed with unknown policy")
	}
}
func TestAllDownReevaluationRemovesAndRecoversRoute(t *testing.T) {
	s, c, rpc := batchFixture(t)
	batchClient(t, s, "existing", "DE", "node-de-1")
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	rpc.calls = 0
	if _, err := s.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		c.reevaluate(t.Context())
	}
	if got := baseRoute(t, c.xray, "existing"); got != "blackhole" || rpc.calls != 1 {
		t.Fatalf("all down: route=%s replace=%d", got, rpc.calls)
	}
	checkNode(t, s, "existing", "DE", "node-de-1")
	if err := s.SetNodeHealth("node-de-1", "alive", 0); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		c.reevaluate(t.Context())
	}
	if got := baseRoute(t, c.xray, "existing"); got != "node-de-1" || rpc.calls != 2 {
		t.Fatalf("recovered: route=%s replace=%d", got, rpc.calls)
	}
}
func TestScoreNeedsTwoFreshSignificantSamples(t *testing.T) {
	s, c, rpc := batchFixture(t)
	s.SetSetting("bal_select_by_quality", "1")
	batchClient(t, s, "stable", "DE", "node-de-2")
	if err := s.SetNodeQuality("node-de-2", 1, 100, 80); err != nil {
		t.Fatal(err)
	}
	for _, score := range []float64{82, 84, 86, 86, 86} {
		if err := s.SetNodeQuality("node-de-1", 1, 100, score); err != nil {
			t.Fatal(err)
		}
		c.reevaluate(t.Context())
		checkNode(t, s, "stable", "DE", "node-de-2")
	}
	if rpc.calls != 0 {
		t.Fatal("stale sample promoted")
	}
	if err := s.SetNodeQuality("node-de-1", 1, 100, 87); err != nil {
		t.Fatal(err)
	}
	c.reevaluate(t.Context())
	checkNode(t, s, "stable", "DE", "node-de-1")
	if rpc.calls != 1 {
		t.Fatal(rpc.calls)
	}
}
func TestCapacityReleaseBeatsScoreHysteresis(t *testing.T) {
	s, c, rpc := batchFixture(t)
	s.SetSetting("bal_select_by_quality", "1")
	batchClient(t, s, "held", "DE", "node-de-1")
	batchClient(t, s, "idle", "DE", "node-de-2")
	if _, err := s.DB().Exec(`UPDATE nodes SET capacity=1, quality_score=CASE id WHEN 'node-de-1' THEN 91 ELSE 90 END`); err != nil {
		t.Fatal(err)
	}
	var seen = []string{"held"}
	c.xray.Stats = batchStats{read: func() ([]string, error) { return seen, nil }}
	c.reevaluate(t.Context())
	checkNode(t, s, "held", "DE", "node-de-1")
	checkNode(t, s, "idle", "DE", "node-de-2")
	seen = nil
	c.reevaluate(t.Context())
	checkNode(t, s, "idle", "DE", "node-de-1")
	if rpc.calls != 1 {
		t.Fatal(rpc.calls)
	}
}

// A free slot is an opportunity, not a reservation. Two reconnects can
// exceed the soft target; the next tick must move only the remaining idle routes.
func TestAnyBurstAfterSlotRelease(t *testing.T) {
	st, c, rpc := batchFixture(t)
	st.SetSetting("bal_load_threshold", "0.90")
	st.SetSetting("bal_select_by_quality", "1")
	if _, err := st.DB().Exec(`UPDATE nodes SET capacity=10, quality_score=CASE id WHEN 'node-de-1' THEN 95 WHEN 'node-nl-1' THEN 94 ELSE 70 END`); err != nil {
		t.Fatal(err)
	}
	const best = "node-de-1"
	const second = "node-nl-1"
	var seen []string
	for i := range 9 {
		email := fmt.Sprintf("held-%d", i)
		batchClient(t, st, email, "any", best)
		seen = append(seen, email)
	}
	for _, id := range []string{"on-second", "return-a", "return-b", "never"} {
		batchClient(t, st, id, "any", second)
	}
	seen = append(seen, "on-second")
	c.xray.Stats = batchStats{read: func() ([]string, error) { return seen, nil }}
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	rpc.calls = 0
	c.reevaluate(t.Context())
	if rpc.calls != 0 {
		t.Fatal("full node attracted offline clients")
	}
	seen = seen[1:]
	c.reevaluate(t.Context())
	for _, id := range []string{"return-a", "return-b", "never"} {
		checkNode(t, st, id, "any", best)
	}
	checkNode(t, st, "on-second", "any", second)
	seen = append(seen, "return-a", "return-b")
	c.reevaluate(t.Context())
	c.reevaluate(t.Context())
	for _, id := range []string{"return-a", "return-b", "held-1"} {
		checkNode(t, st, id, "any", best)
		if got := baseRoute(t, c.xray, id); got != best {
			t.Fatal(id, got)
		}
	}
	for _, id := range []string{"on-second", "never", "held-0"} {
		checkNode(t, st, id, "any", second)
		if got := baseRoute(t, c.xray, id); got != second {
			t.Fatal(id, got)
		}
	}
	if rpc.calls != 2 || c.loads[best].Clients != 10 || c.loads[second].Clients != 1 {
		t.Fatalf("replaces=%d loads=%+v", rpc.calls, c.loads)
	}
}

func TestConcurrentReevaluateAndPushHaveOnePublishedSnapshot(t *testing.T) {
	s, c, rpc := batchFixture(t)
	for _, email := range []string{"first", "second"} {
		batchClient(t, s, email, "DE", "")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { <-start; c.reevaluate(t.Context()) })
		wg.Go(func() {
			<-start
			if _, err := c.PushAssignment(t.Context(), "first", "DE"); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() { <-start; c.ReloadBalancerSettings() })
	}
	close(start)
	wg.Wait()
	// Push may publish the first route separately, but never erase the other one.
	if rpc.calls > 2 || rpc.calls < 1 {
		t.Fatalf("unexpected replacements: %d", rpc.calls)
	}
	for _, email := range []string{"first", "second"} {
		checkNode(t, s, email, "DE", "node-de-1")
		if got := baseRoute(t, c.xray, email); got != "node-de-1" {
			t.Fatal(got)
		}
	}
}
func TestFailoverSourceRecoveryBeforeCommit(t *testing.T) {
	s, c, rpc := batchFixture(t)
	batchClient(t, s, "active", "DE", "node-nl-1")
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNodeHealth("node-nl-1", "down", 3); err != nil {
		t.Fatal(err)
	}
	c.xray.Stats = batchStats{read: func() ([]string, error) { return []string{"active"}, nil }}
	rpc.afterApply = func() {
		if err := s.SetNodeHealth("node-nl-1", "alive", 0); err != nil {
			t.Error(err)
		}
	}
	n, err := c.bal.FailoverNode(t.Context(), "node-nl-1", nil)
	if n != 0 || err == nil {
		t.Fatalf("source recovered but moved=%d err=%v", n, err)
	}
	checkNode(t, s, "active", "DE", "node-nl-1")
	if got := baseRoute(t, c.xray, "active"); got != "node-nl-1" {
		t.Fatal(got)
	}
}
func TestRollbackRestoresPriorDBOnlyLiveAssignment(t *testing.T) {
	// Older point assignments were live + SQLite only until the next full sync.
	s, xc, old := r09OldAssignment(t)
	r09Config(t, `{"rules":[{"type":"field","port":"0-65535","outboundTag":"direct"}]}`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	actual := xc.Routing
	fault := &r09LostReply{RoutingServiceClient: actual, cancel: cancel}
	xc.Routing = fault
	if _, err := New(s, xc).Assign(ctx, old.Email, old.Country, nil); err == nil {
		t.Fatal("expected lost reply")
	}
	xc.Routing = actual
	checkNode(t, s, old.Email, old.Country, old.NodeID)
	if got := baseRoute(t, xc, old.Email); got != old.NodeID {
		t.Fatalf("previous live-only assignment lost: %s", got)
	}
}
