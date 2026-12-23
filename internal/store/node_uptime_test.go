package store

import (
	"path/filepath"
	"testing"
	"time"
)

func uptimeStore(t testing.TB) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "quality.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRecordNodeUptimeSQL(t *testing.T) {
	s := uptimeStore(t)
	now := time.Now().Unix()
	for _, ts := range []int64{now - 3601, now - 3600, now + 3, now + 100} {
		if err := s.AddNodeSample(NodeSample{NodeID: "a", Ts: ts}); err != nil {
			t.Fatal(err)
		}
	}
	count := 4
	check := func(ts int64, h int, ok bool) {
		t.Helper()
		got, err := s.RecordNodeUptime(NodeSample{Ts: ts, NodeID: "a", OK: ok}, h)
		if err != nil {
			t.Fatal(err)
		}
		count++
		var n, up, total int
		if err = s.db.QueryRow(`SELECT COUNT(*),SUM(ok) FROM node_samples WHERE node_id='a' AND ts BETWEEN ? AND ?`, ts-int64(h)*3600, ts).Scan(&n, &up); err != nil {
			t.Fatal(err)
		}
		if err = s.db.QueryRow(`SELECT COUNT(*) FROM node_samples WHERE node_id='a'`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		if want := float64(up) / float64(n) * 100; got != want || total != count {
			t.Fatalf("ts=%d h=%d got %v want %v; rows %d want %d", ts, h, got, want, total, count)
		}
	}
	check(now, 1, true)
	check(now, 1, false)
	check(now+3, 1, true)
	check(now+5000, 24, true)
	check(now, 1, true)
	check(now+100, 1, false)
	if err := s.AddNodeSample(NodeSample{NodeID: "a", Ts: now + 50}); err != nil {
		t.Fatal(err)
	}
	count++
	check(now+101, 1, true)
	s.PruneNodeSamples(0)
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM node_samples`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	check(now+102, 1, true)
	if err := s.ResetNodeSamples("a"); err != nil {
		t.Fatal(err)
	}
	count = 0
	check(now+103, 1, false)
}
func TestRecordNodeUptimeWarmNoHistoryRead(t *testing.T) {
	s := uptimeStore(t)
	record := func(ts int64, ok bool, want float64) {
		t.Helper()
		got, err := s.RecordNodeUptime(NodeSample{NodeID: "a", Ts: ts, OK: ok}, 1)
		if err != nil || got != want {
			t.Fatalf("got %v, %v; want %v", got, err, want)
		}
	}
	record(1, false, 0)
	// The view rejects every history scan (integer overflow), but forwards real inserts.
	_, err := s.db.Exec(`ALTER TABLE node_samples RENAME TO history;
 CREATE VIEW node_samples AS SELECT abs(-9223372036854775808) AS ts,node_id,ok,latency_ms,load_pct,clients FROM history;
 CREATE TRIGGER forward INSTEAD OF INSERT ON node_samples BEGIN INSERT INTO history VALUES(NEW.ts,NEW.node_id,NEW.ok,NEW.latency_ms,NEW.load_pct,NEW.clients); END;`)
	if err != nil {
		t.Fatal(err)
	}
	var ts int64
	if err = s.db.QueryRow(`SELECT ts FROM node_samples`).Scan(&ts); err == nil {
		t.Fatal("guard did not reject SELECT")
	}
	record(3601, true, 50)
	record(3602, true, 100)
}

func TestRecordNodeUptimeDeleteRows(t *testing.T) {
	s := uptimeStore(t)
	if err := s.UpsertNode(Node{ID: "a"}); err != nil {
		t.Fatal(err)
	}
	m := NodeSample{NodeID: "a", Ts: 1}
	if _, err := s.RecordNodeUptime(m, 24); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNodeRows(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(Node{ID: "a"}); err != nil {
		t.Fatal(err)
	}
	m.OK = true
	got, err := s.RecordNodeUptime(m, 24)
	if got != 100 || err != nil {
		t.Fatalf("reused ID: %v, %v", got, err)
	}
}
func TestRecordNodeUptimeRestartAndConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quality.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	m := NodeSample{NodeID: "a", Ts: 5000}
	if _, err = s.RecordNodeUptime(m, 24); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m.OK = true
	errs := make(chan error, 40)
	for i := 0; i < 20; i++ {
		go func() { _, err := s.RecordNodeUptime(m, 24); errs <- err }()
		go func() { errs <- s.AddNodeSample(m) }()
	}
	for i := 0; i < 40; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	m.OK = false
	got, err := s.RecordNodeUptime(m, 24)
	if want := float64(40) / 42 * 100; err != nil || got != want {
		t.Fatalf("concurrent: got %v, %v; want %v", got, err, want)
	}
}

func BenchmarkNodeUptime5760(b *testing.B) {
	for _, mode := range []string{"AddAndSQL", "RecordWarm"} {
		b.Run(mode, func(b *testing.B) {
			s := uptimeStore(b)
			_, err := s.db.Exec(`WITH RECURSIVE seq(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM seq WHERE i<5759) INSERT INTO node_samples(ts,node_id,ok) SELECT i*15,'a',i%5!=0 FROM seq`)
			if err != nil {
				b.Fatal(err)
			}
			ts := int64(5760 * 15)
			if _, err = s.RecordNodeUptime(NodeSample{NodeID: "a", Ts: ts, OK: true}, 24); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				ts += 15
				m := NodeSample{NodeID: "a", Ts: ts, OK: ts%75 != 0}
				if mode == "RecordWarm" {
					if _, err := s.RecordNodeUptime(m, 24); err != nil {
						b.Fatal(err)
					}
				} else {
					if err := s.AddNodeSample(m); err != nil {
						b.Fatal(err)
					}
					if _, _, _, _, n := s.NodeQualityStats("a", ts-86400); n != 5761 {
						b.Fatalf("unexpected SQL count %d", n)
					}
				}
			}
		})
	}
}
func TestCascadeHistoryBoundary(t *testing.T) {
	st := uptimeStore(t)
	now := time.Now().Unix()
	for _, ts := range []int64{now - 100, now - 1} {
		if _, err := st.RecordNodeUptime(NodeSample{NodeID: "n", Ts: ts, OK: true, LatencyMs: 5025}, 24); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.StartCascadeHistory(now); err != nil {
		t.Fatal(err)
	}
	if u, e := st.RecordNodeUptime(NodeSample{NodeID: "n", Ts: now}, 24); e != nil || u != 0 {
		t.Fatal("legacy result was counted", u, e)
	}
	if e := st.StartCascadeHistory(now + 1); e != nil {
		t.Fatal(e)
	}
	u, avg, m, _, n := st.NodeQualityStats("n", 0)
	if n != 1 || u != 0 || avg != 0 || m != 0 {
		t.Fatal("incorrect all-failure history", n, u, avg, m)
	}
	if u, e := st.RecordNodeUptime(NodeSample{NodeID: "n", Ts: now + 2, OK: true, LatencyMs: 17}, 24); e != nil || u != 50 {
		t.Fatal("boundary shifted after restart", u, e)
	}
	var total int
	if e := st.db.QueryRow(`SELECT COUNT(*) FROM node_samples`).Scan(&total); e != nil || total != 4 {
		t.Fatal("history lost", total, e)
	}
	rows, e := st.NodeSamplesSince("n", 0)
	if e != nil || len(rows) != 2 {
		t.Fatal("legacy graph", len(rows), e)
	}
}
