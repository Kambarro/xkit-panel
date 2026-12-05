// Package sysinfo — метрики хоста панели: CPU, RAM, диск, сеть, uptime, loadavg.
// Вынесено из internal/api (этап 1.4): чистая логика чтения /proc и statfs,
// без HTTP и без зависимостей от пакетов проекта.
package sysinfo

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Hardware — ядра CPU, частота, модель, RAM всего/свободно, диск. Для дашборда.
type Hardware struct {
	CPUCores    int     `json:"cpu_cores"`
	CPUModel    string  `json:"cpu_model"`
	CPUMhz      float64 `json:"cpu_mhz"`
	RAMTotalMB  int     `json:"ram_total_mb"`
	RAMUsedMB   int     `json:"ram_used_mb"`
	RAMFreeMB   int     `json:"ram_free_mb"`
	DiskTotalGB float64 `json:"disk_total_gb"`
	DiskUsedGB  float64 `json:"disk_used_gb"`
	DiskFreeGB  float64 `json:"disk_free_gb"`
	UptimeSec   int64   `json:"uptime_sec"`
	LoadAvg1    float64 `json:"loadavg1"`
	LoadAvg5    float64 `json:"loadavg5"`
	LoadAvg15   float64 `json:"loadavg15"`
	GoRoutines  int     `json:"go_routines"`
}

// ReadHardware собирает срез состояния хоста (Linux: /proc + statfs).
func ReadHardware() Hardware {
	h := Hardware{CPUCores: runtime.NumCPU(), GoRoutines: runtime.NumGoroutine()}
	// /proc/cpuinfo — модель + частота
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "model name") && h.CPUModel == "" {
				h.CPUModel = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
			if strings.HasPrefix(line, "cpu MHz") && h.CPUMhz == 0 {
				f, _ := strconv.ParseFloat(strings.TrimSpace(strings.SplitN(line, ":", 2)[1]), 64)
				h.CPUMhz = f
			}
		}
	}
	// /proc/meminfo — RAM всего/свободно (система, не только панель)
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, free, avail, buffers, cached int64
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			v, _ := strconv.ParseInt(f[1], 10, 64) // kB
			switch f[0] {
			case "MemTotal:":
				total = v
			case "MemFree:":
				free = v
			case "MemAvailable:":
				avail = v
			case "Buffers:":
				buffers = v
			case "Cached:":
				cached = v
			}
		}
		h.RAMTotalMB = int(total / 1024)
		if avail > 0 {
			h.RAMFreeMB = int(avail / 1024)
		} else {
			h.RAMFreeMB = int((free + buffers + cached) / 1024)
		}
		h.RAMUsedMB = h.RAMTotalMB - h.RAMFreeMB
	}
	// /proc/uptime
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		f := strings.Fields(string(data))
		if len(f) > 0 {
			up, _ := strconv.ParseFloat(f[0], 64)
			h.UptimeSec = int64(up)
		}
	}
	// /proc/loadavg
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(data))
		if len(f) >= 3 {
			h.LoadAvg1, _ = strconv.ParseFloat(f[0], 64)
			h.LoadAvg5, _ = strconv.ParseFloat(f[1], 64)
			h.LoadAvg15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	// диск через statfs
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		total := uint64(st.Blocks) * uint64(st.Bsize)
		free := uint64(st.Bavail) * uint64(st.Bsize)
		h.DiskTotalGB = float64(total) / 1e9
		h.DiskFreeGB = float64(free) / 1e9
		h.DiskUsedGB = h.DiskTotalGB - h.DiskFreeGB
	}
	return h
}

// ReadCPUPct — грубая загрузка CPU по /proc/stat (дельта за 100мс). Linux.
// Q-3 (аудит): sleep здесь — не синхронизация, а техника измерения: чтобы
// посчитать utilisation, нужны две точки /proc/stat на расстоянии друг от друга.
func ReadCPUPct() float64 {
	idle1, total1 := procStat()
	time.Sleep(100 * time.Millisecond) // интервал замера дельты CPU
	idle2, total2 := procStat()
	dt := total2 - total1
	di := idle2 - idle1
	if dt <= 0 {
		return 0
	}
	return float64(dt-di) / float64(dt) * 100
}

func procStat() (idle, total uint64) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	line := strings.Split(string(data), "\n")[0]
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0
	}
	var vals []uint64
	for _, f := range fields[1:] {
		v, _ := strconv.ParseUint(f, 10, 64)
		vals = append(vals, v)
		total += v
	}
	if len(vals) >= 4 {
		idle = vals[3]
	}
	return
}

// Сетевая нагрузка мастера (дашборд): rx/tx байт/сек по /proc/net/dev.
// УРОК (владелец): в дашборде не хватает сетевой нагрузки/загрузки каналов.
// Считаем дельту счётчиков интерфейсов между вызовами (дашборд опрашивается раз в 10с).

type netSample struct {
	rx, tx uint64
	ts     time.Time
}

var (
	netMu   sync.Mutex
	lastNet *netSample
)

// netDevTotals — сумма rx/tx байт по всем не-loopback интерфейсам.
func netDevTotals() (rx, tx uint64) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "br-") {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(fields[0], 10, 64)
		t, _ := strconv.ParseUint(fields[8], 10, 64)
		rx += r
		tx += t
	}
	return
}

// NetRate — текущая скорость rx/tx байт/сек (дельта с прошлого замера).
func NetRate() (rxSec, txSec float64) {
	rx, tx := netDevTotals()
	now := time.Now()
	netMu.Lock()
	defer netMu.Unlock()
	if lastNet != nil {
		dt := now.Sub(lastNet.ts).Seconds()
		if dt > 0 {
			// счётчики могли сброситься (рестарт интерфейса) — не уходим в минус
			if rx >= lastNet.rx {
				rxSec = float64(rx-lastNet.rx) / dt
			}
			if tx >= lastNet.tx {
				txSec = float64(tx-lastNet.tx) / dt
			}
		}
	}
	lastNet = &netSample{rx: rx, tx: tx, ts: now}
	return
}