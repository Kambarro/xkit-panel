package api

import (
	"fmt"
	"testing"
)

const r11ValidBody = `{"mode":"ru-direct","margin":true,"always":{"proxy_domains":["new.example"]},"dns":{"domestic":"9.9.9.9","remote":["8.8.8.8"]}}`

func TestR11DBFailureRollsBackAllFields(t *testing.T) {
	for _, key := range r11SettingKeys {
		t.Run(key, func(t *testing.T) {
			st, s, before := r11Setup(t)
			// Every original row exists, so UPSERT reaches BEFORE UPDATE on the chosen key.
			trigger := fmt.Sprintf(`CREATE TRIGGER r11_reject BEFORE UPDATE ON settings WHEN NEW.key='%s' BEGIN SELECT RAISE(FAIL,'synthetic routing settings failure'); END`, key)
			if _, err := st.DB().Exec(trigger); err != nil {
				t.Fatal(err)
			}
			w := r11Post(s, r11ValidBody)
			if w.Code != 500 {
				t.Errorf("DB failure on %s HTTP=%d want500", key, w.Code)
			}
			r11AssertUnchanged(t, st, before)
		})
	}
}

func TestR11EventsObserveCommittedSettings(t *testing.T) {
	st, s, _ := r11Setup(t)
	events := 0
	st.EventHook = func(kind, severity, message, meta string) {
		if kind != "routing" || severity != "ok" {
			return
		}
		events++
		got := r11Snapshot(t, st)
		if got["routing_mode"] != "ru-direct" || got["antifilter_margin"] != "1" || got["dns_domestic"] != "9.9.9.9" || got["dns_remote"] != "8.8.8.8" {
			t.Error("success event observed partial/uncommitted settings")
		}
	}
	defer func() { st.EventHook = nil }()
	if w := r11Post(s, r11ValidBody); w.Code != 200 {
		t.Fatalf("valid update HTTP=%d", w.Code)
	}
	if events != 4 {
		t.Fatalf("success events=%d want4", events)
	}
}
