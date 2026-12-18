package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeUFW(t *testing.T, rules string) func() string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	t.Setenv("FW_TEST_LOG", log)
	t.Setenv("FW_TEST_RULES", rules)
	t.Setenv("FW_TEST_FAIL", "")
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	if err := os.WriteFile(filepath.Join(dir, "ufw"), []byte(`#!/bin/sh
if [ "$1" = status ]; then
 echo 'Status: active'
 printf '%s\n' "$FW_TEST_RULES" | while IFS= read -r line; do
  if [ "$2" = numbered ]; then echo "$line"; else echo "${line#*] }"; fi
 done
 exit 0
fi
printf '%s\n' "$*" >> "$FW_TEST_LOG"
if [ "$FW_TEST_FAIL" = yes ]; then
 case "$*" in 'allow 9010/tcp '*|'allow 9011/udp '*|'--force delete 3'|'--force delete 2') exit 1;; esac
fi
`), 0700); err != nil {
		t.Fatal(err)
	}
	return func() string {
		b, err := os.ReadFile(log)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
}

func TestSyncReconcilesPortAndProtocol(t *testing.T) {
	calls := fakeUFW(t, `[ 1] 23567/tcp ALLOW IN Anywhere # XKIT:auto
[ 2] 23567/udp ALLOW IN Anywhere # XKIT:auto
[ 3] 22/udp ALLOW IN Anywhere # XKIT:auto
[ 4] 443/udp ALLOW IN Anywhere # XKIT:auto
[ 5] 443/tcp ALLOW IN Anywhere # XKIT:auto
[ 6] 9000/tcp ALLOW IN Anywhere # XKIT:auto
[ 7] 9000/udp ALLOW IN Anywhere # XKIT:auto
[ 8] 9000/tcp (v6) ALLOW IN Anywhere (v6) # admin
[ 9] 9001/udp ALLOW IN Anywhere # XKIT:auto-admin
[10] 22/tcp ALLOW IN Anywhere # XKIT:auto`)
	if err := Sync(map[int]string{23567: "tcp", 9000: "udp"}, 23567); err != nil {
		t.Fatal(err)
	}
	want := "allow 9000/udp comment XKIT:auto\n--force delete 6\n--force delete 4\n--force delete 3\n--force delete 2"
	if got := calls(); got != want {
		t.Errorf("unexpected mutations: %q", got)
	}
}

func TestSharedPortKeepsBothTransports(t *testing.T) {
	calls := fakeUFW(t, `[ 1] 9111/tcp ALLOW IN Anywhere # XKIT:auto
[ 2] 9111/udp ALLOW IN Anywhere # XKIT:auto`)
	if err := Sync(map[int]string{9111: "tcp,udp"}, 23567); err != nil {
		t.Fatal(err)
	}
	got := calls()
	if !strings.Contains(got, "allow 9111/tcp") || !strings.Contains(got, "allow 9111/udp") || strings.Contains(got, "delete") {
		t.Fatal(got)
	}
}

func TestSyncJoinsErrorsAndContinues(t *testing.T) {
	calls := fakeUFW(t, `[ 1] 9020/udp ALLOW IN Anywhere # XKIT:auto
[ 2] 9021/tcp ALLOW IN Anywhere # XKIT:auto
[ 3] 9022/udp (v6) ALLOW IN Anywhere (v6) # XKIT:auto`)
	t.Setenv("FW_TEST_FAIL", "yes")
	err := Sync(map[int]string{9010: "tcp", 9011: "udp", 23567: "udp"}, 23567)
	if _, ok := err.(interface{ Unwrap() []error }); !ok {
		t.Errorf("expected joined errors, got %v", err)
	}
	for _, pair := range []string{"9010/tcp", "9011/udp", "9021/tcp", "9022/udp"} {
		if err == nil || !strings.Contains(err.Error(), pair) {
			t.Errorf("missing %s: %v", pair, err)
		}
	}
	if got := calls(); !strings.Contains(got, "allow 23567/udp comment XKIT:auto") || !strings.HasSuffix(got, "--force delete 1") {
		t.Errorf("incomplete reconciliation: %q", got)
	}
}

func TestSyncWithoutUFW(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if err := Sync(map[int]string{22: "udp"}, 23567); err != errUFWNotInstalled {
		t.Fatalf("expected missing UFW, got %v", err)
	}
}

func TestSyncPreservesSSHPolicy(t *testing.T) {
	for _, state := range []string{"active", "inactive", "error"} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			t.Setenv("FW_TEST_STATE", state)
			t.Setenv("FW_TEST_LOG", log)
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			if e := os.WriteFile(filepath.Join(dir, "ufw"), []byte(`#!/bin/sh
if [ "$1" = status ]; then
 if [ "$FW_TEST_STATE" = error ]; then echo 'Status: active'; exit 1; fi
 echo "Status: $FW_TEST_STATE"
 echo '23567/tcp ALLOW IN 192.0.2.2 # XKIT:ssh'
 echo '23567/tcp ALLOW IN Anywhere # XKIT:auto'
 echo '[ 7] 192.0.2.5 22/tcp ALLOW IN 192.0.2.2 # XKIT:ssh-fallback'
 echo '[ 9] 23568/tcp ALLOW IN 192.0.2.2 # admin'
 exit 0
fi
printf '%s\n' "$*" >> "$FW_TEST_LOG"
`), 0700); e != nil {
				t.Fatal(e)
			}
			CleanupLegacy(nil, 23567)
			err := Sync(map[int]string{22: "tcp", 23567: "tcp", 23456: "udp"}, 23567)
			if (err == nil) != (state == "active") {
				t.Errorf("state %s: %v", state, err)
			}
			if state == "active" {
				if err = Sync(nil, 23567); err != nil {
					t.Fatal(err)
				}
			}
			b, _ := os.ReadFile(log)
			calls := strings.TrimSpace(string(b))
			if state == "active" {
				if !strings.Contains(calls, "allow 23456/udp") {
					t.Error("managed protocol not opened")
				}
				for _, line := range strings.Split(calls, "\n") {
					if strings.Contains(line, "23567") || strings.Contains(line, " 22/tcp") || strings.Contains(line, "delete ") {
						t.Error(line)
					}
				}
			} else if calls != "" {
				t.Fatal(calls)
			}
		})
	}
}
