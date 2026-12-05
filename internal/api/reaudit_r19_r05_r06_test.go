package api

// reaudit_r19_r05_r06_test.go — регрессии волны 2 (конфиг/рестарт).
// R-19: restartXrayAndSync возвращал nil после 5 неудачных gRPC reconnect.
// R-05: откат смены транспорта не восстанавливал config.json мастера.
// R-06: ensureMasterIPv4DNS писал config.json мимо masterConfigMu.

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xray"
)

// startClosableTestXray — как startTestXray, но позволяет погасить API-сервер,
// чтобы Reconnect гарантированно падал (R-19).
func startClosableTestXray(t *testing.T) (*xray.Client, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cfgJSON := fmt.Sprintf(`{
		"log": {"loglevel": "error"},
		"api": {"tag": "api", "listen": %q, "services": ["HandlerService", "RoutingService", "StatsService"]},
		"inbounds": [{"tag": "api-in", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "api", "protocol": "freedom"}],
		"routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]}
	}`, addr)
	pbCfg, err := serial.LoadJSONConfig(stringReader(cfgJSON))
	if err != nil {
		t.Fatalf("xray config: %v", err)
	}
	inst, err := core.New(pbCfg)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("xray start: %v", err)
	}
	var xc *xray.Client
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		xc, err = xray.Dial(addr)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("xray dial: %v", err)
	}
	var closed bool
	stop := func() {
		if closed {
			return
		}
		closed = true
		inst.Close()
		xc.Close()
	}
	t.Cleanup(stop)
	return xc, stop
}

// stubSystemctl — подменяет systemctl в PATH; restartExit задаёт код рестарта.
func stubSystemctl(t *testing.T, restartExit int) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n  restart) exit %d ;;\n  is-active) echo active ;;\nesac\nexit 0\n", restartExit)
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestR19RestartReportsReconnectFailure(t *testing.T) {
	st := testStoreAPI(t)
	xc, stopXray := startClosableTestXray(t)
	srv := NewServer(st, xc, "test", "test.local")
	stubSystemctl(t, 0) // рестарт «успешен», но gRPC-подключение теряется
	stopXray()
	// Шов: настоящий Reconnect ждёт до 8с на попытку (40с на тест) — здесь мгновенный отказ.
	old := reconnectXray
	reconnectXray = func(*xray.Client) error { return fmt.Errorf("synthetic: connection refused") }
	t.Cleanup(func() { reconnectXray = old })

	if err := srv.restartXrayAndSync(); err == nil {
		t.Fatal("xray запущен по systemctl, но gRPC не подключился — restartXrayAndSync обязан вернуть ошибку, а не nil")
	}
}

func TestR05TransportRollbackRestoresMasterConfig(t *testing.T) {
	srv, st, master := setupMTUApplyTest(t, 1280)
	oldMaster := `{"inbounds":[],"outbounds":[{"tag":"node-mtu","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":5555}]}}]}`
	if err := os.WriteFile(master, []byte(oldMaster), 0600); err != nil {
		t.Fatal(err)
	}
	// Второй stub-каталог с падающим systemctl идёт раньше рабочего из setup.
	stubSystemctl(t, 1)
	if err := st.DB().QueryRow(`SELECT 1`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	st.SetNodeLastGoodCfg("node-mtu", `{"inbounds":[],"outbounds":[]}`)
	err := srv.applyTransport("node-mtu", tunnel.WSTLS)
	if err == nil {
		t.Fatal("ожидался инжектированный провал рестарта")
	}
	after, e := os.ReadFile(master)
	if e != nil {
		t.Fatal(e)
	}
	if string(after) != oldMaster {
		t.Fatalf("apply провалился (%v), но master config.json остался НОВЫМ, хотя нода/БД откатились", err)
	}
}

func TestR06DNSPatchHonorsMasterConfigLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	seed := `{"outbounds":[]}`
	if err := os.WriteFile(path, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	balancer.LockMasterConfig()
	done := make(chan struct{})
	var gotChanged bool
	var gotErr error
	go func() {
		gotChanged, gotErr = ensureMasterIPv4DNS(path)
		close(done)
	}()
	select {
	case <-done:
		balancer.UnlockMasterConfig()
		t.Fatal("ensureMasterIPv4DNS записал config.json, держа masterConfigMu — писатель игнорирует общий lock")
	case <-time.After(200 * time.Millisecond):
		// ожидаемо: писатель ждёт lock
	}
	balancer.UnlockMasterConfig()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ensureMasterIPv4DNS не завершился после освобождения lock")
	}
	if gotErr != nil {
		t.Fatal(gotErr)
	}
	if !gotChanged {
		t.Fatal("после освобождения lock dns-секция должна была добавиться")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "UseIPv4") {
		t.Fatalf("config.json не получил dns-фикс: %s", data)
	}
}
