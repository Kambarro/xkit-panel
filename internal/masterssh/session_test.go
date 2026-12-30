package masterssh

import "testing"

func TestSSHSessionAddr(t *testing.T) {
	for input, want := range map[string]string{
		"192.0.2.1": "192.0.2.1", "2001:0DB8::0001": "2001:db8::1",
		"127.0.0.2": "", "::1": "", "::ffff:192.0.2.1": "", "::ffff:c000:201": "",
		"::": "", "0.0.0.0": "", "224.0.0.1": "", "ff02::1": "", "fe80::1": "", "2001:db8::2%lo": "",
		"192.0.2.1/32": "", "example.invalid": "", "[2001:db8::1]": "",
	} {
		ip, ok := sessionAddr(input)
		if ok != (want != "") || ok && ip.String() != want {
			t.Errorf("%q: %v, %v", input, ip, ok)
		}
	}
}
