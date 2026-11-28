package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemBBRRouteAndTCPBuffers(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "99-xkit.conf")
	state := filepath.Join(dir, "state")
	calls := filepath.Join(dir, "calls")
	if err := os.WriteFile(conf, []byte("net.ipv4.tcp_fastopen=3\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("cubic\n"), 0644); err != nil {
		t.Fatal(err)
	}
	stub := `#!/bin/sh
printf '%s\n' "$*" >> "$BBR_CALLS"
if [ "$1" = "-n" ]; then cat "$BBR_STATE"; exit 0; fi
if [ "$1" = "--system" ]; then
  if grep -q '^net.ipv4.tcp_congestion_control=bbr$' "$XKIT_BBR_CONF"; then printf 'bbr\n' > "$BBR_STATE"; else printf 'cubic\n' > "$BBR_STATE"; fi
fi
if [ "$1" = "-w" ]; then printf 'cubic\n' > "$BBR_STATE"; fi
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "sysctl"), []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("XKIT_BBR_CONF", conf)
	t.Setenv("BBR_STATE", state)
	t.Setenv("BBR_CALLS", calls)
	srv := NewServer(testStoreAPI(t), nil, "test", "test.local").Router()
	request := func(method, body string) map[string]any {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/api/system/bbr", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: code=%d body=%s", method, w.Code, w.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := request(http.MethodGet, ""); got["enabled"] != false {
		t.Fatalf("initial GET: %v", got)
	}
	if got := request(http.MethodPost, `{"enabled":true}`); got["enabled"] != true {
		t.Fatalf("enable: %v", got)
	}
	data, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	managed := []string{
		"net.core.default_qdisc=fq",
		"net.ipv4.tcp_congestion_control=bbr",
		"net.ipv4.ip_forward=1",
		"net.core.rmem_max=16777216",
		"net.core.wmem_max=16777216",
		"net.ipv4.tcp_rmem=4096 87380 16777216",
		"net.ipv4.tcp_wmem=4096 65536 16777216",
	}
	for _, line := range managed {
		if !strings.Contains(string(data), line+"\n") {
			t.Errorf("после включения нет %q; config=%s", line, data)
		}
	}
	if !strings.Contains(string(data), "net.ipv4.tcp_fastopen=3\n") {
		t.Error("потеряна неотносящаяся к BBR настройка")
	}
	if got := request(http.MethodPost, `{"enabled":false}`); got["enabled"] != false {
		t.Fatalf("disable: %v", got)
	}
	data, err = os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range managed {
		key := strings.SplitN(line, "=", 2)[0]
		if strings.Contains(string(data), key+"=") {
			t.Errorf("после выключения остался %s", key)
		}
	}
	if !strings.Contains(string(data), "net.ipv4.tcp_fastopen=3\n") {
		t.Error("после выключения потеряна посторонняя настройка")
	}
	logData, _ := os.ReadFile(calls)
	if !strings.Contains(string(logData), "--system") || !strings.Contains(string(logData), "-w net.ipv4.tcp_congestion_control=cubic") {
		t.Errorf("sysctl не применён: %s", logData)
	}
}
