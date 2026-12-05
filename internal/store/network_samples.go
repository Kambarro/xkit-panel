package store

import (
	"database/sql"
	"errors"
)

// NetworkSample is a paired rate observation in bytes per second. Ts is the
// end of the observation, not the timestamp of the storage bucket.
type NetworkSample struct {
	Ts      int64   `json:"ts"`
	Seconds float64 `json:"seconds"`
	Rx      float64 `json:"rx_bps"`
	Tx      float64 `json:"tx_bps"`
}

const networkBucketSeconds = 10

func (s *Store) AddNetworkSample(p NetworkSample) error {
	// Keep the full observation for each directional maximum and for the live edge.
	_, err := s.db.Exec(`WITH sample(bucket,ts,seconds,rx_bps,tx_bps) AS (VALUES(?,?,?,?,?)),
		kinds(kind) AS (VALUES(0),(1),(2))
		INSERT INTO network_samples(bucket,kind,ts,seconds,rx_bps,tx_bps)
		SELECT bucket,kind,ts,seconds,rx_bps,tx_bps FROM sample CROSS JOIN kinds WHERE 1
		ON CONFLICT(bucket,kind) DO UPDATE SET
			ts=excluded.ts, seconds=excluded.seconds, rx_bps=excluded.rx_bps, tx_bps=excluded.tx_bps
		WHERE (excluded.kind=0 AND excluded.rx_bps>network_samples.rx_bps)
		   OR (excluded.kind=1 AND excluded.tx_bps>network_samples.tx_bps)
		   OR (excluded.kind=2 AND excluded.ts>=network_samples.ts)`,
		p.Ts/networkBucketSeconds, p.Ts, p.Seconds, p.Rx, p.Tx)
	return err
}

func (s *Store) NetworkSamples(since, until int64) ([]NetworkSample, error) {
	rows, err := s.db.Query(`SELECT ts,seconds,rx_bps,tx_bps FROM network_samples
		WHERE bucket BETWEEN ? AND ? AND ts BETWEEN ? AND ? ORDER BY ts`,
		since/networkBucketSeconds, until/networkBucketSeconds, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var points []NetworkSample
	for rows.Next() {
		var p NetworkSample
		if err := rows.Scan(&p.Ts, &p.Seconds, &p.Rx, &p.Tx); err != nil {
			return nil, err
		}
		if len(points) == 0 || p != points[len(points)-1] {
			points = append(points, p)
		}
	}
	return points, rows.Err()
}

func (s *Store) LatestNetworkSample(now int64) (*NetworkSample, error) {
	var p NetworkSample
	err := s.db.QueryRow(`SELECT ts,seconds,rx_bps,tx_bps FROM network_samples
		WHERE bucket BETWEEN ? AND ? AND kind=2 AND ts BETWEEN ? AND ? ORDER BY bucket DESC LIMIT 1`,
		(now-15)/networkBucketSeconds, now/networkBucketSeconds, now-15, now).Scan(&p.Ts, &p.Seconds, &p.Rx, &p.Tx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) PruneNetworkSamples(cutoff int64) {
	s.execLogged(`DELETE FROM network_samples WHERE bucket<?`, cutoff/networkBucketSeconds)
}
