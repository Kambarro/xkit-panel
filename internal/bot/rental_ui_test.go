package bot

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRentalPanelBotCalendar(t *testing.T) {
	b, st := newTestBot(t, "")
	b.tr.client = &http.Client{Transport: new(privacyRecorder)}
	// The API stores a calendar date at the end of the selected UTC day.
	now := time.Now().UTC()
	until := now.AddDate(0, 0, 10).Truncate(24 * time.Hour).Add(24*time.Hour - time.Second)
	if err := st.SetSetting("master_expiry", strconv.FormatInt(until.Unix(), 10)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(store.Node{ID: "n", Name: "Fixture", Country: "DE", Host: "test.invalid", Enabled: true, Expiry: until.Unix()}); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	b.masterExpiryCard(ctx, 999)
	if !strings.Contains(b.lastText, until.Format("02.01.2006")) {
		t.Error("master date shifted")
	}
	b.nodeExpiryCard(ctx, 999, "n")
	if !strings.Contains(b.lastText, until.Format("02.01.2006")) {
		t.Error("node date shifted")
	}
	b.nodesListView(ctx, 999, "test")
	if !strings.Contains(b.lastText, until.Format("02.01.2006")) {
		t.Error("node list day shifted")
	}
	b.nodeExpiryList(ctx, 999)
	if strings.Count(b.lastKB, until.Format("02.01.06")) != 2 {
		t.Error("rental list dates shifted")
	}
	for _, target := range []string{"master", "node:n"} {
		b.beginRentInput(ctx, 999, target)
		b.applyRentDays(ctx, 999, "+30")
	}
	b.masterExpirySet(ctx, 999, "invalid")
	b.nodeExpirySet(ctx, 999, "n", "invalid")
	var got int64
	if err := st.DB().QueryRow(`SELECT expiry FROM nodes WHERE id='n'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	want := until.AddDate(0, 0, 30).Unix()
	if got != want || st.MasterExpiry() != want {
		t.Error("extension lost or invalid callback cleared the date")
	}
}
