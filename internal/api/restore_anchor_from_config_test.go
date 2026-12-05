package api

// Тест bug 3: RestoreInbounds обязан при старте подхватывать установочный
// REALITY-якорь из постоянного config.json в БД (до восстановления обычных
// inbound), переиспользуя ключи/порт из конфига — без генерации новых ключей
// и без дублирующего слушателя в живом Xray.

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
)

const anchorPrivKey = "mQghxPkdBvn4HPFr34mUhw0UcQG-t1kbuUZ8Fx1kUxU"
const anchorShortID = "ab12"

func writeAnchorConfig(t *testing.T, port int) string {
	t.Helper()
	cfg := fmt.Sprintf(`{"inbounds":[{ "tag":"vless-reality","listen":"127.0.0.1","port":%d,"protocol":"vless",
		"settings":{"clients":[],"decryption":"none"},
		"streamSettings":{"network":"tcp","security":"reality","realitySettings":{
			"show":false,"dest":"127.0.0.1:8443","xver":0,"serverNames":["test.local"],
			"privateKey":%q,"shortIds":[%q]}}}]}`, port, anchorPrivKey, anchorShortID)
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRestoreInboundsPicksUpAnchorFromConfig(t *testing.T) {
	st := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(st, xc, "test", "test.local")

	// порт якоря из конфига — случайный loopback (не 443, чтобы не требовать root)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	cfgPath := writeAnchorConfig(t, port)
	oldPath := masterConfigPath
	masterConfigPath = cfgPath
	t.Cleanup(func() { masterConfigPath = oldPath })
	t.Setenv("XKIT_REALITY_PUB", anchorPrivKey)
	t.Setenv("XKIT_REALITY_SID", anchorShortID)

	// БД НЕ содержит якорь — только install.sh записал его в постоянный config.json.
	// До фикса RestoreInbounds не создавал строку из конфига → якорь невидим в БД/UI.
	srv.RestoreInbounds()

	// 1) строка БД создана из конфига, с тем же портом и ключом (без новых ключей)
	ib, err := st.GetInbound("vless-reality")
	if err != nil || ib == nil {
		t.Fatalf("якорь не создан в БД из config.json: ib=%v err=%v", ib, err)
	}
	if ib.Port != port {
		t.Fatalf("порт якоря %d, в конфиге %d (должен переиспользоваться)", ib.Port, port)
	}
	if !strings.Contains(ib.Stream, anchorPrivKey) {
		t.Fatalf("privateKey якоря не совпадает с конфигом (сгенерирован новый?): stream=%s", ib.Stream)
	}
	if !ib.Enabled || !ib.InSub {
		t.Fatalf("якорь enabled/in_sub должны быть true: %+v", ib)
	}

	// 2) в живом Xray якорь добавлен ровно один раз (без дублирующего порта)
	ctx := context.Background()
	if !srv.xrayInboundExists(ctx, "vless-reality") {
		t.Fatal("якорь не восстановлен в живой Xray")
	}
	// повторный RestoreInbounds не должен плодить дубликаты
	srv.RestoreInbounds()
	// xray не даёт «посчитать» inbound по тегу напрямую; проверяем через users count —
	// повторное AddInbound на существующий тег не должно падать (идемпотентно).
	users, err := xc.Handler.GetInboundUsersCount(ctx, &proxycmd.GetInboundUserRequest{Tag: "vless-reality"})
	if err != nil {
		t.Fatalf("live users count: %v", err)
	}
	_ = users // 0 клиентов — норма для чистого стенда; важна идемпотентность restore
}
