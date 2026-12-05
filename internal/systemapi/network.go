package systemapi

import (
	"context"
	"math"
	"time"

	"github.com/kambarro/xkit-panel/internal/logx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/sysinfo"
)

const networkInterval = 5 * time.Second

// SampleNetwork runs independently of the browser and the slower Xray sampler.
// The caller owns the goroutine and waits for it before closing the store.
func SampleNetwork(ctx context.Context, st *store.Store) {
	log := logx.Component("network-metrics")
	ticker := time.NewTicker(networkInterval)
	defer ticker.Stop()
	prev, _ := sysinfo.NetDevCounters()
	at := time.Now()
	var pruneAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			curr, err := sysinfo.NetDevCounters()
			now := time.Now()
			if err != nil {
				log.Warn("read interface counters", "err", err)
			}
			if p, ok := networkRate(prev, curr, at, now); ok {
				if err := st.AddNetworkSample(p); err != nil {
					log.Warn("save sample", "err", err)
				}
			}
			prev, at = curr, now
			if !now.Before(pruneAt) {
				st.PruneNetworkSamples(now.Unix() - 30*86400)
				pruneAt = now.Add(6 * time.Hour)
			}
		}
	}
}

func networkRate(prev, curr map[string]sysinfo.NetCounters, start, end time.Time) (store.NetworkSample, bool) {
	dt := end.Sub(start)
	if end.Unix() <= start.Unix() || dt <= 0 || dt > 2*networkInterval {
		return store.NetworkSample{}, false
	}
	var rx, tx float64
	var haveRX, haveTX bool
	for name, next := range curr {
		old, ok := prev[name]
		if !ok {
			continue // New interface: its existing counters aren't traffic in this interval.
		}
		if next.Rx >= old.Rx {
			rx += float64(next.Rx - old.Rx)
			haveRX = true
		}
		if next.Tx >= old.Tx {
			tx += float64(next.Tx - old.Tx)
			haveTX = true
		}
	}
	seconds := dt.Seconds()
	return store.NetworkSample{Ts: end.Unix(), Seconds: seconds, Rx: rx / seconds, Tx: tx / seconds}, haveRX && haveTX
}

// networkGraph computes legacy rates at their original resolution, then keeps
// each direction's maximum within fixed time buckets from the selected period.
func networkGraph(samples []store.MetricSample, measured []store.NetworkSample, since, until int64) []store.NetworkSample {
	const buckets = 200
	width := (until - since + buckets) / buckets
	type peaks struct{ rx, tx store.NetworkSample }
	var bins [buckets]peaks
	add := func(p store.NetworkSample) {
		if p.Ts < since || p.Ts > until {
			return
		}
		b := &bins[(p.Ts-since)/width]
		if b.rx.Seconds == 0 || p.Rx > b.rx.Rx {
			b.rx = p
		}
		if b.tx.Seconds == 0 || p.Tx > b.tx.Tx {
			b.tx = p
		}
	}
	legacyEnd := until
	if len(measured) != 0 {
		legacyEnd = measured[0].Ts - int64(math.Ceil(measured[0].Seconds))
	}
	var latest store.NetworkSample
	for i := 1; i < len(samples); i++ {
		a, b := samples[i-1], samples[i]
		if b.Ts > legacyEnd {
			break
		}
		dt := float64(b.Ts - a.Ts)
		if dt <= 0 || dt > 60 || b.NetRx < a.NetRx || b.NetTx < a.NetTx {
			continue // Duplicate, miss, or reset; don't display it as a valid measurement.
		}
		latest = store.NetworkSample{Ts: b.Ts, Seconds: dt, Rx: float64(b.NetRx-a.NetRx) / dt, Tx: float64(b.NetTx-a.NetTx) / dt}
		add(latest)
	}
	for _, p := range measured {
		add(p)
		latest = p
	}
	out := make([]store.NetworkSample, 0, 2*buckets+1)
	for _, b := range bins {
		if b.rx.Seconds == 0 {
			continue
		}
		if b.tx.Ts < b.rx.Ts {
			out = append(out, b.tx, b.rx)
		} else {
			out = append(out, b.rx)
			if b.tx != b.rx {
				out = append(out, b.tx)
			}
		}
	}
	if latest.Seconds > 0 && (len(out) == 0 || out[len(out)-1].Ts < latest.Ts) {
		out = append(out, latest)
	}
	return out
}
