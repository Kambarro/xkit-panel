package mtuprobe

import "testing"

func TestSearchFindsBoundary(t *testing.T) {
	const limit = 1420
	ok := func(mtu int) bool { return mtu <= limit }
	best, successes := Search(1000, 1500, ok)
	if best != limit {
		t.Fatalf("best=%d, want %d", best, limit)
	}
	if successes == 0 {
		t.Fatal("successes=0 при проходящих пробах")
	}
}

func TestSearchAllFail(t *testing.T) {
	best, successes := Search(1000, 1500, func(int) bool { return false })
	if successes != 0 {
		t.Fatalf("successes=%d, want 0", successes)
	}
	if best != 1000 {
		t.Fatalf("best=%d, want lo=1000 (но вызывающий обязан проверять successes)", best)
	}
}

func TestSearchAllPass(t *testing.T) {
	best, successes := Search(1000, 1500, func(int) bool { return true })
	if best != 1500 {
		t.Fatalf("best=%d, want hi=1500", best)
	}
	if successes == 0 {
		t.Fatal("successes=0 при всех проходящих пробах")
	}
}

func TestSearchSingleValue(t *testing.T) {
	best, successes := Search(1200, 1200, func(mtu int) bool { return mtu == 1200 })
	if best != 1200 || successes != 1 {
		t.Fatalf("best=%d successes=%d, want 1200/1", best, successes)
	}
}