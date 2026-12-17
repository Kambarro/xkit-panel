package store

import (
	"database/sql"
	"fmt"
	"math"
	"sync"
)

// SQLite has one writer. Order each history mutation together with its cache update.
type nodeUptimeCache struct {
	sync.Mutex
	nodes map[string]*uptimeWindow
}
type uptimePoint struct {
	ts int64
	ok bool
}
type uptimeWindow struct {
	points    []uptimePoint
	up, hours int
	last      int64
	next      sql.NullInt64 // first existing row after last (possible after a clock rollback)
}

func (w *uptimeWindow) add(ts int64, ok bool) {
	w.points = append(w.points, uptimePoint{ts, ok})
	if ok {
		w.up++
	}
}

// RecordNodeUptime persists one sample and returns the fraction of successful probes in the closed window, as a percentage.
func (s *Store) RecordNodeUptime(m NodeSample, windowHours int) (float64, error) {
	if windowHours < 1 || windowHours > 24 {
		return 0, fmt.Errorf("invalid uptime window: %d hours", windowHours)
	}
	span := int64(windowHours) * 3600
	since := int64(math.MinInt64)
	if m.Ts >= math.MinInt64+span {
		since = m.Ts - span
	}
	s.uptime.Lock()
	defer s.uptime.Unlock()
	w := s.uptime.nodes[m.NodeID]
	var entering *uptimeWindow
	if w == nil || w.hours != windowHours || m.Ts < w.last {
		var err error
		w, err = s.loadUptimeWindow(m.NodeID, since, m.Ts)
		if err != nil {
			return 0, err
		}
		w.hours = windowHours
	} else if w.next.Valid && m.Ts >= w.next.Int64 {
		// As the clock catches up, only read previously unseen timestamps.
		var err error
		entering, err = s.loadUptimeWindow(m.NodeID, max(since, w.next.Int64), m.Ts)
		if err != nil {
			return 0, err
		}
	}
	// Restore before writing: an error never leaves a persisted sample for a retry to duplicate.
	if err := s.insertNodeSample(m); err != nil {
		return 0, err
	}
	for len(w.points) > 0 && w.points[0].ts < since {
		if w.points[0].ok {
			w.up--
		}
		w.points = w.points[1:]
	}
	if entering != nil {
		w.points = append(w.points, entering.points...)
		w.up += entering.up
		w.next = entering.next
	}
	w.add(m.Ts, m.OK)
	w.last = m.Ts
	if s.uptime.nodes == nil {
		s.uptime.nodes = make(map[string]*uptimeWindow)
	}
	s.uptime.nodes[m.NodeID] = w
	return float64(w.up) / float64(len(w.points)) * 100, nil
}

func (s *Store) loadUptimeWindow(id string, since, until int64) (*uptimeWindow, error) {
	var w uptimeWindow
	if err := s.db.QueryRow(`SELECT MIN(ts) FROM node_samples WHERE node_id=? AND ts>?`, id, until).Scan(&w.next); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT ts,ok=1 FROM node_samples WHERE node_id=? AND ts BETWEEN ? AND ? ORDER BY ts`, id, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p uptimePoint
		if err := rows.Scan(&p.ts, &p.ok); err != nil {
			return nil, err
		}
		w.add(p.ts, p.ok)
	}
	return &w, rows.Err()
}
