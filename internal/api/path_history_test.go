package api

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"path/filepath"
	"testing"
	"time"
)

func TestMatchedPathHistory(t *testing.T) {
	st, e := store.Open(filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	s := &Server{store: st}
	n := store.Node{ID: "paired", Host: "192.0.2.1", Tunnel: "reality", Port: 443}
	paths := nodesapi.NodePaths{IPv6: nodesapi.AddressPath{Node: "2001:db8::1", Master: "2001:db8::2", State: "ready"}}
	now := time.Now()
	slot := &pathSlot{paths: paths}
	h := s.history(n, slot)
	h.IPv6.History.Record(now, true, 10*time.Millisecond, false)
	s.saveHistory(n, h)
	report := nodesapi.SurveyReport{NodeID: n.ID, Paths: paths, Done: true, Isolated: true, FinishedAt: now.Unix(), Results: []nodesapi.SurveyResult{{Transport: "tcp-reality", Family: "ipv6", DownloadMbps: 41, OK: true}}}
	raw, _ := json.Marshal(report)
	if e = st.SetSetting("survey_"+n.ID, string(raw)); e != nil {
		t.Fatal(e)
	}
	slot = &pathSlot{paths: paths}
	if q := s.pathQuality(n, slot, now)["ipv6"]; q.Samples != 1 || q.Mbps != 41 {
		t.Fatal(q)
	}
	if q := s.pathQuality(n, slot, now.Add(16*time.Minute))["ipv6"]; q.Mbps != 0 {
		t.Fatal("stale speed", q)
	}
	slot.paths.IPv6.Node = "2001:db8::9"
	if q := s.pathQuality(n, slot, now)["ipv6"]; q.Mbps != 0 || q.Samples != 0 {
		t.Fatal("stale endpoint", q)
	}
}
