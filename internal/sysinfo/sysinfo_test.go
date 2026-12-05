package sysinfo

// smoke-тест: на Linux значения обязаны быть непустыми. Проверяем контракт
// «метрики читаются без ошибок», а не конкретные числа хоста.

import "testing"

func TestReadHardwareSmoke(t *testing.T) {
	h := ReadHardware()
	if h.CPUCores <= 0 {
		t.Fatalf("cpu_cores=%d, want >0", h.CPUCores)
	}
	if h.RAMTotalMB <= 0 {
		t.Fatalf("ram_total_mb=%d, want >0", h.RAMTotalMB)
	}
	if h.RAMUsedMB < 0 || h.RAMUsedMB > h.RAMTotalMB {
		t.Fatalf("ram_used=%d вне [0,%d]", h.RAMUsedMB, h.RAMTotalMB)
	}
	if h.DiskTotalGB <= 0 {
		t.Fatalf("disk_total_gb=%v, want >0", h.DiskTotalGB)
	}
	if h.DiskFreeGB < 0 || h.DiskFreeGB > h.DiskTotalGB {
		t.Fatalf("disk_free=%v вне [0,%v]", h.DiskFreeGB, h.DiskTotalGB)
	}
	if h.UptimeSec <= 0 {
		t.Fatalf("uptime_sec=%d, want >0", h.UptimeSec)
	}
}

func TestReadCPUPctRange(t *testing.T) {
	pct := ReadCPUPct()
	if pct < 0 || pct > 100 {
		t.Fatalf("cpu_pct=%v вне [0,100]", pct)
	}
}

func TestNetDevCountersFiltersVirtualInterfaces(t *testing.T) {
	data := `lo: 600 0 0 0 0 0 0 0 700
eth0: 80 0 0 0 0 0 0 0 90
veth123: 100 0 0 0 0 0 0 0 200
docker0: 100 0 0 0 0 0 0 0 200
br-abc: 100 0 0 0 0 0 0 0 200
eth1: invalid 0 0 0 0 0 0 0 100`
	if got := parseNetDevCounters(data); len(got) != 1 || got["eth0"] != (NetCounters{Rx: 80, Tx: 90}) {
		t.Fatalf("parsed counters: %+v", got)
	}
}
