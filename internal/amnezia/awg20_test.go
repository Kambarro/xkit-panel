package amnezia

import (
	"strconv"
	"strings"
	"testing"
)

func TestAWG20Params(t *testing.T) {
	p, err := GenParamsVersion("2.0")
	if err != nil { t.Fatal(err) }
	if p.S3 < 8 || p.S3 > 55 || p.S4 < 4 || p.S4 > 27 || p.S4 == 16 || p.RandomTrailers || p.Version != "2.0" { t.Fatalf("2.0 params wrong: %+v", p) }
	peer := Peer{Name: "t", PrivateKey: "x", PublicKey: "y", Address: "10.8.1.2/32", ServerPub: "z", Endpoint: "example.com:443", Params: p, DNS: "1.1.1.1"}
	conf := peer.ClientConf()
	for _, bad := range []string{"I1 =", "RandomTrailers"} {
		if contains(conf, bad) { t.Fatalf("2.0 conf must not contain %q:\n%s", bad, conf) }
	}
	for _, need := range []string{"Jc =", "Jmin =", "Jmax =", "S1 =", "S2 =", "S3 =", "S4 =", "H1 =", "H2 =", "H3 =", "H4 ="} {
		if !contains(conf, need) { t.Fatalf("2.0 conf missing %q", need) }
	}
	p31, _ := GenParamsVersion("3.1")
	if p31.S3 == 0 || p31.S4 == 0 || !p31.RandomTrailers { t.Fatal("3.1 params wrong") }
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (func() bool { for i := 0; i+len(sub) <= len(s); i++ { if s[i:i+len(sub)] == sub { return true } }; return false })() }

// AWG 2.0: H1-H4 должны быть случайными 32-битными, не 1/2/3/4 (дефолтные
// WireGuard message types → Amnezia отключена, клиент отвергает конфиг).
func TestAWG20MagicHeadersRandom(t *testing.T) {
	p, err := GenParamsVersion("2.0")
	if err != nil { t.Fatal(err) }
	seen := map[int64]bool{}
	for _, h := range [][2]string{{"H1", p.H1}, {"H2", p.H2}, {"H3", p.H3}, {"H4", p.H4}} {
		v := h[1]
		if v == "" || v == "1" || v == "2" || v == "3" || v == "4" {
			t.Errorf("%s = %q — дефолтный WireGuard magic", h[0], v)
		}
		if strings.Contains(v, "-") {
			t.Errorf("%s = %q — диапазон, ожидалось точечное значение", h[0], v)
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 5 || n > 2147483647 {
			t.Errorf("%s = %q — не валидный точечный ≤ 2^31-1", h[0], v)
		}
		if seen[n] { t.Errorf("H-значения должны быть уникальными, повтор %d", n) }
		seen[n] = true
	}
	p31, _ := GenParamsVersion("3.1")
	if p31.H1 != "1" || p31.H2 != "2" || p31.H3 != "3" || p31.H4 != "4" {
		t.Errorf("3.1 H должны быть 1/2/3/4")
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (func() bool { for i := 0; i+len(sub) <= len(s); i++ { if s[i:i+len(sub)] == sub { return true } }; return false })() }

// AWG 2.0: H1-H4 должны быть случайными 32-битными, не 1/2/3/4 (дефолтные
// WireGuard message types → Amnezia отключена, клиент отвергает конфиг).
func TestAWG20MagicHeadersRandom(t *testing.T) {
	p, err := GenParamsVersion("2.0")
	if err != nil {
		t.Fatal(err)
	}
	// H1-H4 для 2.0 — диапазоны "lo-hi", непересекающиеся, ≤ 2^31-1
	type rng struct{ lo, hi int64 }
	var ranges []rng
	for _, h := range [][2]string{{"H1", p.H1}, {"H2", p.H2}, {"H3", p.H3}, {"H4", p.H4}} {
		v := h[1]
		parts := strings.SplitN(v, "-", 2)
		if len(parts) != 2 {
			t.Fatalf("%s = %q — ожидался диапазон lo-hi", h[0], v)
		}
		lo, err1 := strconv.ParseInt(parts[0], 10, 64)
		hi, err2 := strconv.ParseInt(parts[1], 10, 64)
		if err1 != nil || err2 != nil || lo < 5 || hi > 2147483647 || hi <= lo {
			t.Errorf("%s = %q — невалидный диапазон (нужны lo≥5, hi≤2^31-1, lo<hi)", h[0], v)
		}
		if hi-lo < 1000 {
			t.Errorf("%s = %q — ширина < 1000 (спека bivlked)", h[0], v)
		}
		ranges = append(ranges, rng{lo, hi})
	}
	// непересечение
	for i := 0; i < len(ranges); i++ {
		for j := i + 1; j < len(ranges); j++ {
			if ranges[i].lo <= ranges[j].hi && ranges[j].lo <= ranges[i].hi {
				t.Errorf("диапазоны пересекаются: %v и %v", ranges[i], ranges[j])
			}
		}
	}
	// 3.1 — остаются жёстко 1/2/3/4
	p31, _ := GenParamsVersion("3.1")
	if p31.H1 != "1" || p31.H2 != "2" || p31.H3 != "3" || p31.H4 != "4" {
		t.Errorf("3.1 H должны быть 1/2/3/4, got %s/%s/%s/%s", p31.H1, p31.H2, p31.H3, p31.H4)
	}
}
