// Package appexclude — pure-Go policy списка Android-приложений, исключаемых
// из VPN-туннеля (split-tunneling bypass). Не зависит от store/http/сети:
// только нормализация, валидация и объединение builtin+extra списков.
//
// Пресет 30 канонических RU-пакетов взят из исследования RKS Global
// (https://rks.global/ru/research/vpn-detection) как пресет-список; мы НЕ
// утверждаем гарантии детекта для каждого конкретного приложения.
//
// Безопасность: package ID валидируется ASCII Java-like regex; CRLF, wildcard,
// запятые, URL, не-ASCII отвергаются (защита от header-injection/XSS в
// downstream генераторах подписок).
package appexclude

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Бюджеты доставки. MaxCSVBytes — бюджет на merged CSV (builtin ∪ extras),
// которым список уходит в HTTP-заголовок/конфиг подписки. НЕ утверждается как
// лимит nginx — это наша гарантия, что сохранённый список помещается в доставку.
const (
	MaxCSVBytes          = 2048 // max bytes of comma-joined merged list
	MaxPackagesCount     = 128  // max count of merged (builtin ∪ extras)
	MaxPackageLen        = 255  // max length of a single package ID
	MaxHappProviderIDLen = 128  // max length of Happ provider id
)

// Config — хранимая конфигурация списка exclude-apps.
// Enabled opt-in (Default=false). HappProviderID — только поле хранения для
// Happ Advanced per-app параметра; НИКАКИХ сетевых обращений из этого пакета.
type Config struct {
	Enabled        bool     `json:"enabled"`
	ExtraPackages  []string `json:"extra_packages"`
	HappProviderID string   `json:"happ_provider_id,omitempty"`
}

// ValidationError — ошибка валидации поля конфигурации. Хранится как
// *ValidationError, чтобы слой API отличал её (→ 400) от ошибки хранилища
// (→ 500) через errors.As.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	return e.Field + ": " + e.Reason
}

// Default — безопасный opt-in: список выключен, extras пусты, provider id пуст.
// Используется при отсутствии setting (lazy reading) и при reset.
func Default() Config {
	return Config{Enabled: false, ExtraPackages: nil, HappProviderID: ""}
}

// builtinPackages — пресет 30 канонических RU-пакетов (источник: RKS Global,
// https://rks.global/ru/research/vpn-detection; пресет-список без гарантий детекта).
// Порядок алфавитный (детерминированный): com.* затем ru.*.
var builtinPackages = []string{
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

// BuiltinPackages возвращает копию 30 канонических пакетов (копия — чтобы
// вызывающий не мутировал канон).
func BuiltinPackages() []string {
	out := make([]string, len(builtinPackages))
	copy(out, builtinPackages)
	return out
}

// packageIDRe — ASCII Java-like package ID: сегменты через точку, каждый
// начинается с буквы/underscore, далее буквы/цифры/underscore; минимум одна
// точка. Отвергает CRLF, wildcard, запятые, URL, не-ASCII, неточку, пустые
// сегменты, сегмент с цифры в начале.
var packageIDRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)

// happProviderIDRe — ASCII provider id: [A-Za-z0-9_-]{1,128}.
var happProviderIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Normalize приводит Config к каноническому виду и валидирует его.
//   - Enabled сохраняется как есть.
//   - ExtraPackages: trim, drop пустых, dedupe (case-SENSITIVE — регистр package
//     ID не меняется; Com.X и com.x — разные ID), dedupe против builtin,
//     детерминированная алфавитная сортировка.
//   - Каждый package ID: regex + MaxPackageLen.
//   - HappProviderID: trim; если непустой — regex [A-Za-z0-9_-]{1,128}.
//   - Бюджеты merged (builtin ∪ extras): count <= 128, CSV bytes <= 2048.
//
// При ошибке возвращает Config{} и *ValidationError. Идемпотентна.
func Normalize(cfg Config) (Config, error) {
	// --- HappProviderID ---
	pid := strings.TrimSpace(cfg.HappProviderID)
	if pid != "" {
		if len(pid) > MaxHappProviderIDLen || !happProviderIDRe.MatchString(pid) {
			return Config{}, &ValidationError{
				Field:  "happ_provider_id",
				Reason: "должен соответствовать [A-Za-z0-9_-]{1,128}",
			}
		}
	}

	// --- ExtraPackages ---
	builtin := BuiltinPackages()
	seen := make(map[string]struct{}, len(builtin)+len(cfg.ExtraPackages))
	for _, p := range builtin {
		seen[p] = struct{}{} // builtin занимает свои ID — extras-дубликаты удалятся
	}

	var extras []string
	for _, raw := range cfg.ExtraPackages {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if len(p) > MaxPackageLen {
			return Config{}, &ValidationError{
				Field:  "extra_packages",
				Reason: "package ID длиннее " + strconv.Itoa(MaxPackageLen) + " байт: " + truncate(p, 32),
			}
		}
		if !packageIDRe.MatchString(p) {
			return Config{}, &ValidationError{
				Field:  "extra_packages",
				Reason: "невалидный package ID (ASCII Java-like, минимум одна точка): " + truncate(p, 32),
			}
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		extras = append(extras, p)
	}

	if len(extras) > 0 {
		sort.Strings(extras)
	}

	out := Config{
		Enabled:        cfg.Enabled,
		ExtraPackages:  extras,
		HappProviderID: pid,
	}

	// --- Бюджеты доставки merged (builtin ∪ extras) ---
	merged := Packages(out)
	if len(merged) > MaxPackagesCount {
		return Config{}, &ValidationError{
			Field:  "extra_packages",
			Reason: "слишком много пакетов: " + strconv.Itoa(len(merged)) + " > " + strconv.Itoa(MaxPackagesCount),
		}
	}
	if csvBytes(merged) > MaxCSVBytes {
		return Config{}, &ValidationError{
			Field:  "extra_packages",
			Reason: "merged CSV превышает бюджет доставки " + strconv.Itoa(MaxCSVBytes) + " байт",
		}
	}

	return out, nil
}

// Packages возвращает builtin ∪ extras (dedupe case-sensitive, алфавитная
// сортировка) независимо от Enabled — список доступен для ручного экспорта
// даже при выключенном флаге. Бюджет доставки ре-валидируется в Normalize;
// сохранённый Config всегда проходит Normalize, поэтому merged укладывается
// в MaxCSVBytes/MaxPackagesCount.
func Packages(cfg Config) []string {
	builtin := BuiltinPackages()
	merged := make([]string, 0, len(builtin)+len(cfg.ExtraPackages))
	seen := make(map[string]struct{}, len(builtin)+len(cfg.ExtraPackages))
	for _, p := range builtin {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			merged = append(merged, p)
		}
	}
	for _, p := range cfg.ExtraPackages {
		pt := strings.TrimSpace(p) // trim defensively для вручную-построенного Config
		if pt == "" {
			continue
		}
		if _, ok := seen[pt]; !ok {
			seen[pt] = struct{}{}
			merged = append(merged, pt)
		}
	}
	sort.Strings(merged)
	return merged
}

// csvBytes — длина comma-joined merged списка в байтах (без аллокации).
func csvBytes(packages []string) int {
	if len(packages) == 0 {
		return 0
	}
	total := 0
	for _, p := range packages {
		total += len(p)
	}
	return total + len(packages) - 1 // запятые
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
