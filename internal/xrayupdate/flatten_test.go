package xrayupdate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFlatConfigBothCores(t *testing.T) {
	cfg := `{"dns":{"servers":["127.0.0.1"]},"inbounds":[{"tag":"local","protocol":"socks","port":10111,"listen":"127.0.0.1","settings":{"accounts":[{"user":"sample","pass":"demo"}]}}],"outbounds":[
 {"tag":"a","protocol":"vless","streamSettings":{"network":"tcp"},"settings":{"vnext":[{"address":"localhost","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none","flow":""}]}]}},
 {"tag":"b","protocol":"vmess","settings":{"vnext":[{"address":"localhost","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000002","security":"auto","alterId":0}]}]}},
 {"tag":"c","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},
 {"tag":"d","protocol":"http","settings":{"headers":{"X-Example":"sample"},"servers":[{"address":"localhost","port":8080,"users":[{"user":"sample","pass":"demo"}]}]}},
 {"tag":"e","protocol":"shadowsocks","settings":{"servers":[{"address":"localhost","port":1234,"method":"aes-128-gcm","password":"sample"}]}},
 {"tag":"f","protocol":"trojan","settings":{"servers":[{"address":"localhost","port":443,"password":"sample"}]}}],
 "routing":{"rules":[{"type":"field","port":"443","outboundTag":"a"}]}}`
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	bin := os.Getenv("XKIT_XRAY_BIN")
	if err := PrepareRestore(path, bin); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Outbounds []struct {
			Tag      string
			Settings map[string]any
		}
	}
	if err := json.Unmarshal(got, &doc); err != nil || len(doc.Outbounds) != 6 {
		t.Fatal("wrong number of outbounds")
	}
	for i, o := range doc.Outbounds {
		if o.Tag != string("abcdef"[i]) || o.Settings["address"] == nil || o.Settings["port"] == nil || o.Settings["servers"] != nil || o.Settings["vnext"] != nil || o.Settings["users"] != nil {
			t.Fatalf("outbound %d not converted", i)
		}
	}
	for _, field := range []string{`"dns":{"servers":["127.0.0.1"]}`, `"accounts":[`, `"outboundTag":"a"`, `"streamSettings":{"network":"tcp"}`, `"encryption":"none"`, `"id":"00000000-0000-4000-8000-000000000002"`, `"method":"aes-128-gcm"`, `"headers":{"X-Example":"sample"}`, `"password":"sample"`} {
		if !bytes.Contains(got, []byte(field)) {
			t.Error("lost field", field)
		}
	}
	if err := PrepareRestore(path, bin); err != nil {
		t.Fatal(err)
	}
	if again, e := os.ReadFile(path); e != nil || !bytes.Equal(again, got) {
		t.Fatal("not idempotent")
	}
}

func TestFlatConfigRejectsAmbiguous(t *testing.T) {
	for _, settings := range []string{
		`{"servers":[{"address":"localhost","port":1080,"users":[{},{}]}]}`,
		`{"servers":[{"address":"localhost","port":1080,"users":[{"user":"demo","pass":"demo","bad":1}]}]}`,
		`{"servers":[{"address":"localhost","port":1080}],"port":1001}`,
		`{"servers":[],"servers":[{"address":"localhost","port":1080}]}`,
		`{"servers":[{"address":"localhost","port":1080.5}]}`,
		`{"servers":[{"address":"localhost","port":1080,"users":[{"user":"demo","pass":42}]}]}`,
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		raw := `{"outbounds":[{"protocol":"socks","settings":` + settings + `}]}`
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := PrepareRestore(path, ""); err == nil || strings.Contains(err.Error(), "demo") {
			t.Fatal("accepted unsafe settings or leaked account")
		}
		if got, e := os.ReadFile(path); e != nil || string(got) != raw {
			t.Fatal("original changed on failure")
		}
	}
}
