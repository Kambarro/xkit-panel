package api

import (
	"testing"

	"github.com/kambarro/xkit-panel/internal/systemapi"
)

func TestNginxCriticalNote(t *testing.T) {
	cases := map[string]bool{"1.24.0": true, "1.30.6": true, "1.30.7": false, "1.31.8": true, "1.31.9": false, "1.28.0": true}
	for v, want := range cases {
		got := systemapi.NginxCriticalNote(v) != ""
		if got != want {
			t.Errorf("nginx %s: critical=%v, want %v", v, got, want)
		}
	}
}

// TestNginxCriticalNoteVersionSuffixes — разбор числового префикса версии
// (задача 1.2.4 #4): 1.30.7-custom / 1.31.9-rc — пропатченные, НЕ уязвимы.
// Строгий util.AtoiSafe давал ложное «УЯЗВИМ» (patch «9-custom» → 0).
func TestNginxCriticalNoteVersionSuffixes(t *testing.T) {
	// пропатченные релизы с суффиксом — не уязвимы
	safe := []string{"1.30.7-custom", "1.30.7+deb12u1", "1.31.9-rc", "1.31.9-mainline", "1.30.7"}
	for _, v := range safe {
		if got := systemapi.NginxCriticalNote(v); got != "" {
			t.Errorf("nginx %s: критическое предупреждение %q, ожидалось отсутствие (пропатчено)", v, got)
		}
	}
	// уязвимые с суффиксом — patch ниже фикса
	vuln := []string{"1.30.6-custom", "1.31.8-rc", "1.30.5+deb", "1.31.0-custom"}
	for _, v := range vuln {
		if got := systemapi.NginxCriticalNote(v); got == "" {
			t.Errorf("nginx %s: ожидалось УЯЗВИМ, получено пусто", v)
		}
	}
	// пустой patch: «1.31.» → parts=["1","31",""], systemapi.VersionNum("")=0 <9 → уязвим
	if got := systemapi.NginxCriticalNote("1.31."); got == "" {
		t.Error(`nginx "1.31." с пустым patch: ожидалось УЯЗВИМ`)
	}
	// rc без цифры в patch: «1.31.rc» → systemapi.VersionNum("rc")=0 <9 → уязвим
	if got := systemapi.NginxCriticalNote("1.31.rc"); got == "" {
		t.Error(`nginx "1.31.rc": ожидалось УЯЗВИМ`)
	}
}

// TestVersionNumLeadingDigits — ведущие цифры части версии.
func TestVersionNumLeadingDigits(t *testing.T) {
	cases := map[string]int{"9-custom": 9, "9": 9, "": 0, "rc": 0, "12+deb": 12, "07": 7}
	for s, want := range cases {
		if got := systemapi.VersionNum(s); got != want {
			t.Errorf("systemapi.VersionNum(%q)=%d, want %d", s, got, want)
		}
	}
}
