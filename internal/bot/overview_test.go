package bot

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestOverviewStart(t *testing.T) {
	b, st := newTestBot(t, "testuser")
	rec := new(privacyRecorder)
	b.tr.client = &http.Client{Transport: rec}
	now := time.Now().UTC()
	if err := st.UpsertNode(store.Node{ID: "a", Name: "A", Enabled: true, Health: "down", Expiry: now.Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	b.overview(t.Context(), b.adminID, false)
	if len(rec.calls) != 1 || b.lastKB != mainMenu() || !strings.HasPrefix(b.lastText, "🔴") || !strings.Contains(b.lastText, "Все ноды недоступны") || !strings.Contains(b.lastText, "аренда") || !strings.Contains(b.lastText, "Включено: 1") || strings.Contains(b.lastText, "CPU") {
		t.Fatalf("start: %s", b.lastText)
	}
}

func TestOverviewDetails(t *testing.T) {
	b, st := newTestBot(t, "testuser")
	rec := new(privacyRecorder)
	b.tr.client = &http.Client{Transport: rec}
	now := time.Now().UTC()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	b.overviewHealth = func() (int64, string) { return now.Add(-time.Hour).Unix(), "сбой <x> &" }
	used, total := 4.5, 20.0
	must(st.AddMetric(store.MetricSample{Ts: now.Unix(), CPUPct: 12.25, RAMMB: 330, RAMTotal: 995, DiskUsedGB: &used, DiskTotalGB: &total, Online: 1}))
	must(st.AddNetworkSample(store.NetworkSample{Ts: now.Unix(), Seconds: 5, Rx: 1024, Tx: 512}))
	must(st.UpsertNode(store.Node{ID: "a", Name: "A<&>", Enabled: true, Health: "alive", Expiry: now.Add(8 * 24 * time.Hour).Unix()}))
	must(st.SetAssignment(store.Assignment{Email: "testuser", Country: "any", NodeID: "a", Status: "active"}))
	must(st.SaveRental("master", "", 0, now.Add(30*24*time.Hour).Unix()))
	_, err := st.DB().Exec(`INSERT INTO traffic_hourly(kind,id,hour,up,down) VALUES ('client','testuser',?,5,7),('client','testuser',?,10,5),('client','testuser',?,1,1),('node','a',?,99,100)`, now.Unix(), now.Add(-48*time.Hour).Unix(), now.Add(-9*24*time.Hour).Unix(), now.Unix())
	must(err)
	b.overview(t.Context(), 42, true)
	b.overview(t.Context(), -999, false)
	b.overview(t.Context(), b.adminID, true)
	if len(rec.calls) != 1 {
		t.Fatal("wrong recipient or extra calls", len(rec.calls))
	}
	for _, want := range []string{"сбой &lt;x&gt; &amp;", now.Add(-time.Hour).Format("02.01.06 15:04 UTC"), "CPU: 12%", "RAM: 330/995 МБ", "Диск: 4.5/20.0 ГБ", "↓ 1.0 КБ/с", "↑ 512 Б/с", "24 ч: 12 Б", "7 д: 27 Б", "30 д: 29 Б", "онлайн: 1", "С трафиком за 24 ч: 1", "A&lt;&amp;&gt;: 1", "(8 дн.)", "(30 дн.)"} {
		if !strings.Contains(b.lastText, want) {
			t.Errorf("missing %s: %s", want, b.lastText)
		}
	}
	for _, action := range []string{"m:main", "m:status", "m:doctor", "nx:list", "m:nodes", "m:users"} {
		if !strings.Contains(b.lastKB, action) {
			t.Errorf("missing %q", action)
		}
	}
}

func TestOverviewNoObservation(t *testing.T) {
	b, st := newTestBot(t, "testuser")
	rec := new(privacyRecorder)
	b.tr.client = &http.Client{Transport: rec}
	now := time.Now().UTC()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.AddMetric(store.MetricSample{Ts: now.Unix() - 60, CPUPct: 99, Online: 32}))
	must(st.AddNetworkSample(store.NetworkSample{Ts: now.Unix() - 60, Seconds: 5, Rx: 1024}))
	_, err := st.DB().Exec(`INSERT INTO traffic_hourly(kind,id,hour,up,down) VALUES ('client','testuser',?,1,1)`, now.Add(-9*24*time.Hour).Unix())
	must(err)
	must(st.SaveRental("master", "", 0, now.Add(time.Hour).Unix()))
	b.overview(t.Context(), b.adminID, true)
	for _, label := range []string{"Доктор", "Проверенная копия", "CPU", "RAM", "Диск", "Скорость", "онлайн", "24 ч", "7 д"} {
		if !strings.Contains(b.lastText, label+": неизвестно") {
			t.Errorf("%s: %s", label, b.lastText)
		}
	}
	if !strings.HasPrefix(b.lastText, "⚠️") || !strings.Contains(b.lastText, "Ноды не используются") || !strings.Contains(b.lastText, "30 д: 2 Б") {
		t.Error(b.lastText)
	}
	must(st.UpsertNode(store.Node{ID: "bad", Health: "unknown", Enabled: true}))
	b.overview(t.Context(), b.adminID, false)
	if strings.Contains(b.lastText, "резерва нет") || !strings.Contains(b.lastText, "неизвестно: 1") {
		t.Fatal(b.lastText)
	}
	must(st.SetNodeHealth("bad", "down", 3))
	must(st.SetRoutingMode("solo"))
	b.overview(t.Context(), b.adminID, false)
	if strings.Contains(b.lastText, "резерва нет") || !strings.Contains(b.lastText, "выход через мастер") {
		t.Fatal(b.lastText)
	}
	must(st.Close())
	b.overview(t.Context(), b.adminID, true)
	for _, want := range []string{"Ноды: неизвестно", "Включено: неизвестно", "аренда неизвестно", "30 д: неизвестно"} {
		if !strings.Contains(b.lastText, want) {
			t.Fatal(b.lastText)
		}
	}
}
