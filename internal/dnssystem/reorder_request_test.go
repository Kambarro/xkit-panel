package dnssystem

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSystemDNSReorderRequest(t *testing.T) {
	for _, n := range []int{1, 2, 3, 4, 8, 16, 17} {
		ips := make([]string, n)
		for i := range ips {
			ips[i] = fmt.Sprintf("192.0.2.%d", i+1)
		}
		ips[0] = "2001:db8::1"
		data, _ := json.Marshal(ips)
		for _, extra := range []string{"", `,"reorder":true`} {
			for _, action := range []string{"preview", "apply"} {
				more := extra
				if action == "apply" {
					more += `,"confirm":true,"token":"` + strings.Repeat("d", 74) + `"`
				}
				body := `{"action":"` + action + `","servers":` + string(data) + more + `}`
				if _, ok := Decode(strings.NewReader(body)); ok != (n >= 2 && n <= 16) {
					t.Errorf("%s size=%d reorder=%t accepted=%t", action, n, extra != "", ok)
				}
			}
		}
	}
	for _, body := range []string{
		`{"action":"status","reorder":true}`,
		`{"action":"preview","restore":"original","reorder":true}`,
		`{"action":"preview","servers":["192.0.2.1","192.0.2.2"],"reorder":false}`,
		`{"action":"preview","servers":["192.0.2.1","192.0.2.2"],"reorder":null}`,
		`{"action":"preview","servers":["192.0.2.1","192.0.2.1"],"reorder":true}`,
		`{"action":"preview","servers":["192.0.2.1","127.0.0.1"],"reorder":true}`,
		`{"action":"preview","restore":"previous","servers":null}`,
	} {
		if _, ok := Decode(strings.NewReader(body)); ok {
			t.Errorf("invalid request accepted: %s", body)
		}
	}
}
