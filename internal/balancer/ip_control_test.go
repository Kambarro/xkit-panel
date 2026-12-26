package balancer

import (
	"context"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type ipControlStats struct {
	statscmd.StatsServiceClient
	calls  int
	onCall func()
}

func (s *ipControlStats) GetStatsOnlineIpList(context.Context, *statscmd.GetStatsRequest, ...grpc.CallOption) (*statscmd.GetStatsOnlineIpListResponse, error) {
	s.calls++
	if s.onCall != nil {
		s.onCall()
	}
	now := time.Now().Unix()
	return &statscmd.GetStatsOnlineIpListResponse{Ips: map[string]int64{"192.0.2.1": now, "192.0.2.2": now}}, nil
}

func TestIPControlEnforcement(t *testing.T) {
	st := testStore(t)
	for _, id := range []string{"a", "b"} {
		if err := st.UpsertClient(store.Client{Email: id, UUID: id, SubID: id, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := st.SetClientIPLimit(id, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.DB().Exec(`UPDATE clients SET tg_chat_id=123`); err != nil {
		t.Fatal(err)
	}
	stats := &ipControlStats{}
	c := NewController(st, &xray.Client{Stats: stats})
	notifications := 0
	c.NotifyClient = func(context.Context, int64, string) error { notifications++; return nil }
	set := func(value string) {
		if err := st.SetSetting("bal_ip_control", value); err != nil {
			t.Fatal(err)
		}
	}
	check := func(calls, want int) {
		t.Helper()
		c.enforceIPLimits(t.Context())
		var events int
		if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='ip_limit'`).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if stats.calls != calls || notifications != want || events != want {
			t.Errorf("RPCs=%d events=%d notifications=%d; want %d/%d/%d", stats.calls, events, notifications, calls, want, want)
		}
	}
	set("0")
	check(0, 0)
	set("1")
	stats.onCall = func() { set("0") } // OFF while the first RPC is in flight
	check(1, 0)
	stats.onCall = nil
	set("1")
	check(3, 2)
	set("0")
	check(3, 2)
}
