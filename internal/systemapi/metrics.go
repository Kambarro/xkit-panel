package systemapi

// metrics.go — история метрик и агрегаты за период (этап 1.4, шаг 2.5).
// Трафик = дельта кумулятивных счётчиков rx/tx. Логика перенесена без изменений.

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// GET /api/metrics?period=5m|1h|12h|24h|7d|30d — история метрик + агрегаты за период.
// Трафик = дельта кумулятивных счётчиков rx/tx за период (реальный объём ГБ).
// Нагрузка = avg/max CPU, RAM. Онлайн = avg/max.
func (a *API) MetricsHistory(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	network := r.URL.Query().Get("network")
	if network == "recent" {
		points, err := a.Store.NetworkSamples(now-120, now)
		if err != nil {
			http.Error(w, "network metrics unavailable", http.StatusInternalServerError)
			return
		}
		httpx.WriteJSON(w, map[string]any{"until": now, "network_graph": points})
		return
	}
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "1h"
	}
	sec := PeriodSeconds(period)
	if network == "1" && sec > PeriodSeconds("30d") {
		http.Error(w, "network history is limited to 30 days", http.StatusBadRequest)
		return
	}
	since := now - int64(sec)
	samples, err := a.Store.MetricsSince(since)
	if err != nil {
		http.Error(w, "metrics unavailable", http.StatusInternalServerError)
		return
	}
	// агрегаты
	var cpuSum, cpuMax float64
	var diskSum, diskMax, diskTotal float64
	var diskCount int
	var ramSum, ramMax int
	var onlineSum, onlineMax int
	var rxTotal, txTotal int64
	var last *store.MetricSample
	if len(samples) > 0 {
		last = &samples[len(samples)-1]
	}
	for i := range samples {
		m := &samples[i]
		cpuSum += m.CPUPct
		if m.DiskUsedGB != nil && m.DiskTotalGB != nil && *m.DiskTotalGB > 0 {
			diskCount++
			diskSum += *m.DiskUsedGB
			diskMax = max(diskMax, *m.DiskUsedGB)
			diskTotal = *m.DiskTotalGB
		}
		if m.CPUPct > cpuMax {
			cpuMax = m.CPUPct
		}
		ramSum += m.RAMMB
		if m.RAMMB > ramMax {
			ramMax = m.RAMMB
		}
		onlineSum += m.Online
		if m.Online > onlineMax {
			onlineMax = m.Online
		}
	}
	n := len(samples)
	if n > 0 {
		// трафик: дельта кумулятивных счётчиков (учитывает сброс при рестарте интерфейса)
		rxTotal = CounterDelta(samples, func(m store.MetricSample) int64 { return m.NetRx })
		txTotal = CounterDelta(samples, func(m store.MetricSample) int64 { return m.NetTx })
	}
	// даунсэмпл для графика (макс ~200 точек)
	graph := Downsample(samples, 200)
	avg := func(sum float64) float64 {
		if n == 0 {
			return 0
		}
		return sum / float64(n)
	}
	resp := map[string]any{
		"period": period, "samples": n, "since": since, "until": now,
		"traffic_rx_bytes": rxTotal, "traffic_tx_bytes": txTotal,
		"traffic_total_bytes": rxTotal + txTotal,
		"cpu_avg":             avg(cpuSum), "cpu_max": cpuMax,
		"ram_avg_mb": int(avg(float64(ramSum))), "ram_max_mb": ramMax,
		"online_avg": int(avg(float64(onlineSum))), "online_max": onlineMax,
		"ram_total_mb": lastRAMTotal(last),
		"graph":        graph,
	}
	// Прореживаем диск отдельно: старые строки без statfs не должны вытеснять первые замеры.
	if diskCount > 0 && network != "1" {
		resp["disk_samples"] = diskCount
		resp["disk_avg_gb"] = diskSum / float64(diskCount)
		resp["disk_max_gb"] = diskMax
		resp["disk_total_gb"] = diskTotal
		var disk []store.MetricSample
		step := (diskCount + 199) / 200
		seen := 0
		for i := len(samples) - 1; i >= 0; i-- {
			m := samples[i]
			if m.DiskUsedGB == nil || m.DiskTotalGB == nil || *m.DiskTotalGB <= 0 {
				continue
			}
			if seen%step == 0 {
				disk = append(disk, m)
			}
			seen++
		}
		slices.Reverse(disk)
		resp["disk_graph"] = disk
	}
	if network == "1" {
		points, err := a.Store.NetworkSamples(since, now)
		if err != nil {
			http.Error(w, "network metrics unavailable", http.StatusInternalServerError)
			return
		}
		resp["network_graph"] = networkGraph(samples, points, since, now)
	}
	httpx.WriteJSON(w, resp)
}

func lastRAMTotal(m *store.MetricSample) int {
	if m == nil {
		return 0
	}
	return m.RAMTotal
}

// counterDelta — сумма положительных дельт кумулятивного счётчика (сброс → 0, не минус).
func CounterDelta(samples []store.MetricSample, get func(store.MetricSample) int64) int64 {
	var total int64
	for i := 1; i < len(samples); i++ {
		d := get(samples[i]) - get(samples[i-1])
		if d > 0 {
			total += d
		}
	}
	return total
}

func Downsample(samples []store.MetricSample, maxPoints int) []store.MetricSample {
	if len(samples) <= maxPoints {
		return samples
	}
	// шаг округляем ВВЕРХ: иначе при 500→200 получалось 250 точек (кап нарушался)
	step := (len(samples) + maxPoints - 1) / maxPoints
	if step < 1 {
		step = 1
	}
	var out []store.MetricSample
	for i := 0; i < len(samples); i += step {
		out = append(out, samples[i])
	}
	return out
}

func PeriodSeconds(p string) int {
	switch p {
	case "5m":
		return 300
	case "15m":
		return 900
	case "1h":
		return 3600
	case "6h":
		return 21600
	case "12h":
		return 43200
	case "24h", "1d":
		return 86400
	case "7d", "1w":
		return 604800
	case "30d":
		return 2592000
	default:
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			return n
		}
		return 3600
	}
}
