package apikeys

// Тесты примитивов после выноса из internal/api (этап 1.4).

import (
	"strings"
	"testing"
	"time"
)

func TestHashAndVerifySecret(t *testing.T) {
	secret := "s3cr3t-value"
	h := HashSecret(secret)
	if len(h) != 64 || strings.ToLower(h) != h {
		t.Fatalf("hash=%q, ожидался 64-символьный hex в нижнем регистре", h)
	}
	if !VerifySecret(secret, h) {
		t.Fatal("VerifySecret не подтвердил собственный хэш")
	}
	if VerifySecret("другой-секрет", h) {
		t.Fatal("VerifySecret подтвердил чужой секрет")
	}
	if VerifySecret(secret, "") {
		t.Fatal("VerifySecret подтвердил пустой хэш")
	}
}

func TestLimiterBlocksAfterTenFailures(t *testing.T) {
	l := NewLimiter()
	const ip = "203.0.113.9"
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow(ip); !ok {
			t.Fatalf("попытка %d заблокирована раньше времени", i+1)
		}
	}
	ok, retry := l.Allow(ip)
	if ok {
		t.Fatal("11-я попытка должна быть заблокирована")
	}
	if retry <= 0 || retry > 15*time.Minute {
		t.Fatalf("retryAfter=%v вне ожидаемого диапазона", retry)
	}
	// другой IP не затронут
	if ok, _ := l.Allow("198.51.100.1"); !ok {
		t.Fatal("блокировка одного IP задела другой")
	}
}

func TestPrefixAndNameRe(t *testing.T) {
	if Prefix != "xk_" {
		t.Fatalf("Prefix=%q, ожидался xk_", Prefix)
	}
	for _, good := range []string{"a", "my key-1", "API_2.0"} {
		if !NameRe.MatchString(good) {
			t.Errorf("NameRe отверг допустимое имя %q", good)
		}
	}
	for _, bad := range []string{"", "имя", strings.Repeat("a", 65), "with/slash", "with:colon"} {
		if NameRe.MatchString(bad) {
			t.Errorf("NameRe принял недопустимое имя %q", bad)
		}
	}
}