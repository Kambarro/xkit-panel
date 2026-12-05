package util

import "testing"

func TestHumanBytes(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0 Б"},
		{512, "512 Б"},
		{1024, "1.0 КБ"},
		{1536, "1.5 КБ"},
		{1048576, "1.0 МБ"},
		{1073741824, "1.0 ГБ"},
		{512 * 1024 * 1024 * 1024, "512 ГБ"},
	}
	for _, c := range cases {
		if got := HumanBytes(c.in); got != c.want {
			t.Errorf("HumanBytes(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}