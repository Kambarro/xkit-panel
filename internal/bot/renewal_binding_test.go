package bot

import (
	"strings"
	"testing"
	"time"
)

func TestBindingRenewal(t *testing.T) {
	b, w := setupMenu(t)
	open := func(t *testing.T, button string) {
		t.Helper()
		b.tr.client.Transport = w
		bindingChange(t, b, `expiry=2000000000,uuid='original',sub_id='sub1'`)
		b.handleMessage(t.Context(), 999, "/users")
		bindingClick(t, b, w, "Sam")
		if button != "Продлить" {
			bindingClick(t, b, w, "Продлить")
		}
	}
	for _, button := range []string{"Продлить", "+30", "+90", "Бессрочно", "Своё", "input"} {
		for _, change := range []string{`expiry=expiry+1`, `uuid='other'`, `sub_id='replacement'`} {
			t.Run(button+"/"+change, func(t *testing.T) {
				open(t, button)
				if button == "input" {
					bindingClick(t, b, w, "Своё")
					b.handleMessage(t.Context(), 999, "abc")
					if b.states[999] == nil {
						t.Fatal("expected input after invalid number")
					}
					bindingChange(t, b, change)
					b.handleMessage(t.Context(), 999, "45")
				} else {
					bindingDuringAck(b, w, func() { bindingChange(t, b, change) })
					bindingClick(t, b, w, button)
				}
				want := int64(2000000000)
				if change == `expiry=expiry+1` {
					want++
				}
				cl, err := b.store.GetClient("client@example.org")
				if err != nil || cl == nil || cl.Expiry != want || b.states[999] != nil || strings.Contains(b.lastKB, "+30 дней") {
					t.Fatalf("stale renewal accepted or input still active (want expiry %d)", want)
				}
			})
		}
	}
	for _, button := range []string{"+30", "+90", "Своё", "Бессрочно"} {
		open(t, button)
		bindingClick(t, b, w, button)
		if button == "Своё" {
			b.handleMessage(t.Context(), 999, "5")
		}
		var want int64
		if days := map[string]int{"+30": 30, "+90": 90, "Своё": 5}[button]; days != 0 {
			want = time.Unix(2000000000, 0).AddDate(0, 0, days).Unix()
		}
		if cl, err := b.store.GetClient("client@example.org"); err != nil || cl == nil || cl.Expiry != want || b.states[999] != nil {
			t.Fatalf("fresh renewal failed: %s", button)
		}
	}
}
