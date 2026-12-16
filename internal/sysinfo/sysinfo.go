// Package sysinfo — метрики хоста панели: CPU, RAM, диск, сеть, uptime, loadavg.
// Вынесено из internal/api (этап 1.4): чистая логика чтения /proc и statfs,
// без HTTP и без зависимостей от пакетов проекта.
package sysinfo

import (
	"os"
	"runtime"
	"strconv"
	"strings"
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
	h.DiskUsedGB, h.DiskTotalGB = RootDiskGB()
	h.DiskFreeGB = h.DiskTotalGB - h.DiskUsedGB
	return h
}

// RootDiskGB возвращает нулевую ёмкость, если измерение недоступно.
func RootDiskGB() (used, total float64) {
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) != nil || st.Bavail > st.Blocks {
		return 0, 0
	}
	return float64(st.Blocks-st.Bavail) * float64(st.Bsize) / 1e9, float64(st.Blocks) * float64(st.Bsize) / 1e9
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

// NetDevTotals reads the same host interface counters for volume and speed.
func NetDevTotals() (int64, int64, error) {
	counters, err := NetDevCounters()
	if err != nil {
		return 0, 0, err
	}
	var rx, tx int64
	for _, c := range counters {
		rx += c.Rx
		tx += c.Tx
	}
	return rx, tx, nil
}

type NetCounters struct{ Rx, Tx int64 }

func NetDevCounters() (map[string]NetCounters, error) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	return parseNetDevCounters(string(data)), nil
}

func parseNetDevCounters(data string) map[string]NetCounters {
	out := make(map[string]NetCounters)
	for _, line := range strings.Split(data, "\n") {
		name, counters, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		iface := strings.TrimSpace(name)
		if iface == "lo" || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "br-") {
			continue
		}
		fields := strings.Fields(counters)
		if len(fields) < 9 {
			continue
		}
		r, rerr := strconv.ParseInt(fields[0], 10, 64)
		t, terr := strconv.ParseInt(fields[8], 10, 64)
		if rerr == nil && terr == nil && r >= 0 && t >= 0 {
			out[iface] = NetCounters{Rx: r, Tx: t}
		}
	}
	return out
}
