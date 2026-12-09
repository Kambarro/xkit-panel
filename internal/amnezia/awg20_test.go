package amnezia

import (
	"strconv"
	"testing"
)

func TestAWG20Params(t *testing.T) {
	p, err := GenParamsVersion("2.0")
	if err != nil { t.Fatal(err) }
	if p.S3 != 0 || p.S4 != 0 || p.RandomTrailers || p.Version != "2.0" { t.Fatalf("2.0 params wrong: %+v", p) }
	peer := Peer{Name: "t", PrivateKey: "x", PublicKey: "y", Address: "10.8.1.2/32", ServerPub: "z", Endpoint: "example.com:443", Params: p, DNS: "1.1.1.1"}
	conf := peer.ClientConf()
	for _, bad := range []string{"S3 =", "S4 =", "I1 =", "RandomTrailers"} {
		if contains(conf, bad) { t.Fatalf("2.0 conf must not contain %q:\n%s", bad, conf) }
	}
	for _, need := range []string{"Jc =", "Jmin =", "Jmax =", "S1 =", "S2 =", "H1 =", "H2 =", "H3 =", "H4 ="} {
		if !contains(conf, need) { t.Fatalf("2.0 conf missing %q", need) }
	}
	p31, _ := GenParamsVersion("3.1")
	if p31.S3 == 0 || !p31.RandomTrailers { t.Fatal("3.1 params wrong") }
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (func() bool { for i := 0; i+len(sub) <= len(s); i++ { if s[i:i+len(sub)] == sub { return true } }; return false })() }

// AWG 2.0: H1-H4 должны быть случайными 32-битными, не 1/2/3/4 (дефолтные
// WireGuard message types → Amnezia отключена, клиент отвергает конфиг).
func TestAWG20MagicHeadersRandom(t *testing.T) {
	p, err := GenParamsVersion("2.0")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, h := range [][2]string{{"H1", p.H1}, {"H2", p.H2}, {"H3", p.H3}, {"H4", p.H4}} {
		v := h[1]
		if v == "" || v == "1" || v == "2" || v == "3" || v == "4" {
			t.Errorf("%s = %q — дефолтный WireGuard magic, нужен случайный", h[0], v)
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 || n > 2147483647 {
			t.Errorf("%s = %q — не валидный 32-битный ≤ 2^31-1 (Windows-совместимость)", h[0], v)
		}
		if seen[v] {
			t.Errorf("H-значения должны быть уникальными, повтор %q", v)
		}
		seen[v] = true
	}
	// 3.1 — остаются жёстко 1/2/3/4
	p31, _ := GenParamsVersion("3.1")
	if p31.H1 != "1" || p31.H2 != "2" || p31.H3 != "3" || p31.H4 != "4" {
		t.Errorf("3.1 H должны быть 1/2/3/4, got %s/%s/%s/%s", p31.H1, p31.H2, p31.H3, p31.H4)
	}
}
