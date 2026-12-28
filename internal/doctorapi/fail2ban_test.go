package doctorapi

import (
	"os"
	"testing"
)

func TestFail2banCheckReadOnly(t *testing.T) {
	st := camoStore(t)
	st.SetSetting("ssh_port", "32123")
	for _, tc := range []struct {
		name, service, jail, status string
		fix                         bool
	}{
		{"missing", "", "", "warn", true},
		{"inactive", "3", "0", "warn", true},
		{"custom", "0", "1", "warn", false},
		{"running", "0", "0", "warn", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("UNEXPECTED", dir+"/unexpected")
			if tc.service != "" {
				for name, body := range map[string]string{
					"systemctl": `case "$*" in
 'is-active --quiet fail2ban') exit ` + tc.service + `;;
 'is-enabled fail2ban') echo enabled;;
 *) echo "$*" >> "$UNEXPECTED"; exit 9;;
esac`,
					"fail2ban-client": `case "$*" in
 'status sshd') exit ` + tc.jail + `;;
 'get sshd actions') echo 'actions: nftables-multiport';;
 'get sshd action nftables-multiport port') echo 32123;;
 'get sshd action nftables-multiport protocol') echo tcp;;
 *) echo "$*" >> "$UNEXPECTED"; exit 9;;
esac`,
				} {
					if err := os.WriteFile(dir+"/"+name, []byte("#!/bin/sh\n"+body), 0700); err != nil {
						t.Fatal(err)
					}
				}
			}
			c := fail2banCheck(st)
			if tc.name == "running" && (c.RepairHint == nil || c.RepairHint.Code != "f2b_nft_missing") {
				t.Fatalf("running without nft: %+v", c)
			}
			if data, err := os.ReadFile(dir + "/unexpected"); !os.IsNotExist(err) {
				t.Fatalf("unexpected commands: %s (%v)", data, err)
			}
			if c.ID != "f2b" || c.Status != tc.status || c.Fixable != tc.fix {
				t.Fatalf("%+v", c)
			}
		})
	}
}
