package appexclude

// Тесты pure-Go policy пакета списка Android bypass-приложений.
// Контракт: Default opt-in (Enabled=false), 30 канонических RKS пакетов,
// Normalize с детерминированной сортировкой/dedupe/валидацией, бюджет доставки.

import (
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestDefaultIsOptIn(t *testing.T) {
	d := Default()
	if d.Enabled {
		t.Fatal("Default().Enabled должен быть false (безопасный opt-in)")
	}
	if len(d.ExtraPackages) != 0 {
		t.Fatalf("Default().ExtraPackages должен быть пуст, got %v", d.ExtraPackages)
	}
	if d.HappProviderID != "" {
		t.Fatalf("Default().HappProviderID должен быть пуст, got %q", d.HappProviderID)
	}
}

func TestBuiltinPackagesCanonical30(t *testing.T) {
	got := BuiltinPackages()
	want := []string{
		"com.avito.android", "com.idamob.tinkoff.android", "com.uma.musicvk",
		"com.vk.vkvideo", "com.vkontakte.android", "com.wildberries.ru",
		"com.yandex.browser", "ru.alfabank.mobile.android", "ru.beru.android",
		"ru.dublgis.dgismobile", "ru.foodfox.client", "ru.kinopoisk",
		"ru.mail.mailapp", "ru.megafon.mlk", "ru.megamarket.marketplace",
		"ru.mts.mymts", "ru.nspk.mirpay", "ru.ok.android", "ru.oneme.app",
		"ru.ozon.app.android", "ru.rostel", "ru.rutube.app", "ru.sbcs.store",
		"ru.sberbankmobile", "ru.vk.store", "ru.vtb24.mobilebanking.android",
		"ru.yandex.music", "ru.yandex.taxi", "ru.yandex.yandexmaps", "ru.zen.android",
	}
	if len(got) != 30 {
		t.Fatalf("BuiltinPackages: хотим 30, got %d (%v)", len(got), got)
	}
	for i, p := range want {
		if i >= len(got) || got[i] != p {
			t.Fatalf("BuiltinPackages[%d]: хотим %q, got %q (full=%v)", i, p, got, got)
		}
	}
	seen := map[string]bool{}
	for _, p := range got {
		if seen[p] {
			t.Fatalf("дубликат внутри builtin: %q", p)
		}
		seen[p] = true
	}
}

func TestBuiltinUnderDeliveryBudget(t *testing.T) {
	// 30 канонических пакетов сами по себе укладываются в бюджет доставки 2048.
	pkgs := BuiltinPackages()
	csv := strings.Join(pkgs, ",")
	if len(csv) >= MaxCSVBytes {
		t.Fatalf("builtin CSV %d байт >= бюджета %d", len(csv), MaxCSVBytes)
	}
	if len(pkgs) >= MaxPackagesCount {
		t.Fatalf("builtin count %d >= MaxPackagesCount %d", len(pkgs), MaxPackagesCount)
	}
}

func TestPackagesAlwaysMergedRegardlessOfEnabled(t *testing.T) {
	// Список доступен для ручного экспорта даже когда Enabled=false.
	cfg := Config{Enabled: false, ExtraPackages: []string{"ru.example.app", "com.foo.bar"}}
	got := Packages(cfg)
	if len(got) != 30+2 {
		t.Fatalf("Packages: хотим 32 (30 builtin + 2 extras), got %d (%v)", len(got), got)
	}
	if !sort.StringsAreSorted(got) {
		t.Fatalf("Packages не отсортирован: %v", got)
	}
	contains := func(s string) bool {
		for _, p := range got {
			if p == s {
				return true
			}
		}
		return false
	}
	if !contains("ru.example.app") || !contains("com.foo.bar") {
		t.Fatalf("extras потеряны в merged: %v", got)
	}
}

func TestNormalizeTrimDropBlankDedupeSort(t *testing.T) {
	in := Config{
		Enabled: true,
		ExtraPackages: []string{
			"  ru.zeta.app  ", "", "   ", "ru.zeta.app", // trim + drop blank + dedupe
			"com.alpha.app", "ru.example.app",
			"com.avito.android", // дубликат builtin — должен исчезнуть из extras
		},
	}
	out, err := Normalize(in)
	if err != nil {
		t.Fatalf("Normalize: неожиданная ошибка: %v", err)
	}
	if !out.Enabled {
		t.Fatal("Enabled не preserved")
	}
	want := []string{"com.alpha.app", "ru.example.app", "ru.zeta.app"}
	if len(out.ExtraPackages) != len(want) {
		t.Fatalf("extras: хотим %v, got %v", want, out.ExtraPackages)
	}
	for i, p := range want {
		if out.ExtraPackages[i] != p {
			t.Fatalf("extras[%d]: хотим %q, got %q (full=%v)", i, p, out.ExtraPackages[i], out.ExtraPackages)
		}
	}
}

func TestNormalizeCasePreservedAndCaseSensitiveDedupe(t *testing.T) {
	// Регистр package ID не меняется; dedupe чувствителен к регистру:
	// Com.AVITO.Android НЕ считается дубликатом builtin com.avito.android.
	in := Config{Enabled: true, ExtraPackages: []string{"Com.AVITO.Android", "Com.AVITO.Android"}}
	out, err := Normalize(in)
	if err != nil {
		t.Fatalf("Normalize: неожиданная ошибка: %v", err)
	}
	if len(out.ExtraPackages) != 1 || out.ExtraPackages[0] != "Com.AVITO.Android" {
		t.Fatalf("case preservation/dedupe: хотим [Com.AVITO.Android], got %v", out.ExtraPackages)
	}
	merged := Packages(out)
	hasLower, hasMixed := false, false
	for _, p := range merged {
		if p == "com.avito.android" {
			hasLower = true
		}
		if p == "Com.AVITO.Android" {
			hasMixed = true
		}
	}
	if !hasLower || !hasMixed {
		t.Fatalf("case-sensitive merge потерял один из вариантов: %v", merged)
	}
}

func TestNormalizeRejectsBadPackageIDs(t *testing.T) {
	bad := []string{
		"com.evil\r\nInjection: bad",    // CRLF внутри строки
		"com.*.wild",                    // wildcard
		"com.wild?",                     // wildcard ?
		"com.a,b",                       // запятая
		"http://x.com",                  // URL
		"https://y.ru",                  // URL
		"com.апп",                       // не ASCII (кириллица)
		"<script>",                      // XSS / не-package
		"nosegment",                     // нет точки — не соответствует regex
		".leading.dot",                  // сегмент пустой
		"trailing.dot.",                 // сегмент пустой
		"1numeric.start",                // сегмент начинается с цифры
		strings.Repeat("a.", 130) + "z", // > MaxPackageLen
	}
	for _, b := range bad {
		_, err := Normalize(Config{Enabled: true, ExtraPackages: []string{b}})
		if err == nil {
			t.Fatalf("ожидалась ошибка валидации для %q", b)
		}
		ve, ok := err.(*ValidationError)
		if !ok {
			t.Fatalf("ожидался *ValidationError для %q, got %T: %v", b, err, err)
		}
		if ve.Field == "" {
			t.Fatalf("ValidationError без Field для %q", b)
		}
	}
}

func TestNormalizeRejectsOverCountBudget(t *testing.T) {
	// builtin=30, лимит merged count=128 → extras > 98 должны падать.
	extras := make([]string, 99)
	for i := range extras {
		extras[i] = "p" + strconv.Itoa(i) + ".x"
	}
	_, err := Normalize(Config{Enabled: true, ExtraPackages: extras})
	if err == nil {
		t.Fatal("ожидалась ошибка: превышен MaxPackagesCount")
	}
}

func TestNormalizeRejectsOverByteBudget(t *testing.T) {
	// Несколько длинных, но валидных package ID, чтобы merged CSV > 2048 байт
	// при count <= 128. Каждая ~210 байт, 12 штук = ~2520 + builtin ~930 + commas.
	extras := make([]string, 12)
	for i := range extras {
		extras[i] = "a" + strconv.Itoa(i) + "." + strings.Repeat("b", 208)
	}
	_, err := Normalize(Config{Enabled: true, ExtraPackages: extras})
	if err == nil {
		t.Fatal("ожидалась ошибка: превышен MaxCSVBytes бюджета доставки")
	}
}

func TestNormalizeHappProviderID(t *testing.T) {
	if _, err := Normalize(Config{Enabled: true, HappProviderID: ""}); err != nil {
		t.Fatalf("пустой happ_provider_id должен быть валиден: %v", err)
	}
	out, err := Normalize(Config{Enabled: true, HappProviderID: "  abc-123_X  "})
	if err != nil {
		t.Fatalf("тримминг happ_provider_id: %v", err)
	}
	if out.HappProviderID != "abc-123_X" {
		t.Fatalf("happ_provider_id не триммится: %q", out.HappProviderID)
	}
	bad := []string{
		"идентификатор", // кириллица
		"has space",     // пробел внутри
		"has.dot",       // точка не из allowed set [A-Za-z0-9_-]
		"has/slash",
		"a:b",
		strings.Repeat("a", 129), // > 128
	}
	for _, b := range bad {
		_, err := Normalize(Config{Enabled: true, HappProviderID: b})
		if err == nil {
			t.Fatalf("ожидалась ошибка happ_provider_id для %q", b)
		}
	}
}

func TestNormalizeIdempotent(t *testing.T) {
	once, err := Normalize(Config{Enabled: true, ExtraPackages: []string{"ru.z.app", "com.a.app", "ru.z.app"}})
	if err != nil {
		t.Fatalf("первая Normalize: %v", err)
	}
	twice, err := Normalize(once)
	if err != nil {
		t.Fatalf("вторая Normalize: %v", err)
	}
	if len(twice.ExtraPackages) != len(once.ExtraPackages) {
		t.Fatalf("не идемпотентно: %v vs %v", once.ExtraPackages, twice.ExtraPackages)
	}
	for i := range once.ExtraPackages {
		if once.ExtraPackages[i] != twice.ExtraPackages[i] {
			t.Fatalf("не идемпотентно на [%d]", i)
		}
	}
}
