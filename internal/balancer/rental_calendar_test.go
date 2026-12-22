package balancer

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRentalReminderDates(t *testing.T) {
	st := testStore(t)
	end := time.Date(2032, 2, 29, 23, 59, 59, 0, time.UTC).Unix()
	if err := st.SetSetting("master_expiry", strconv.FormatInt(end, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE nodes SET expiry=? WHERE id='node-de-1'`, end); err != nil {
		t.Fatal(err)
	}
	c := &Controller{store: st}
	count := 0
	c.NotifyAdmin = func(_ context.Context, msg string) error {
		count++
		if !strings.Contains(msg, "29.02.2032") || strings.Contains(msg, "клиенты переедут") {
			t.Error("reminder must use the selected date and not promise migration")
		}
		return nil
	}
	for _, days := range []int64{7, 3, 1} {
		for range 2 {
			c.processNodeExpiryNotifications(t.Context(), end-days*86400)
		}
	}
	if count != 6 {
		t.Fatalf("master and node once for each window, got %d", count)
	}
}
