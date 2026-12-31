package systemapi

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestServerDNSInventoryCommentBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	for _, marker := range []string{"#", ";"} {
		for _, sep := range []string{"", " ", "\t"} {
			data := "nameserver 192.0.2.1" + sep + marker + "main\r\nnameserver 2001:db8::1\n"
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			want := []string{"192.0.2.1", "2001:db8::1"}
			if sep == "" {
				want = want[1:]
			}
			if got, partial := nameservers(path); partial != (sep == "") || !slices.Equal(got, want) {
				t.Errorf("%q: %v partial=%t", data, got, partial)
			}
		}
	}
}

func TestServerDNSInventoryPreservesOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	for _, count := range []int{1, 2, 3, 4, 5, 16, 17, 40} {
		var ips []string
		for i := range count {
			ip := fmt.Sprintf("192.0.2.%d", i+1)
			if i%2 == 1 {
				ip = fmt.Sprintf("2001:db8::%x", i)
			}
			ips = append(ips, ip)
		}
		if err := os.WriteFile(path, []byte("# test\nnameserver "+strings.Join(ips, "\nnameserver ")+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got, partial := nameservers(path)
		if partial || !slices.Equal(got, ips) {
			t.Errorf("n=%d: %v partial=%t", count, got, partial)
		}
	}
}
