package nodesapi

import (
	"os/exec"
	"strings"
	"testing"
)

// bash -n для скрипта: синтаксис должен быть валиден.
func bashCheck(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n failed: %v: %s\n--- script ---\n%s", err, out, script)
	}
}

func TestIsReservedSSHPort(t *testing.T) {
	reserved := []int{22, 80, 443, 2222, 2200, 8022, 8443, 8444, 10250, 62789}
	for _, p := range reserved {
		if !IsReservedSSHPort(p) {
			t.Errorf("port %d должен быть reserved", p)
		}
	}
	// вне диапазона
	for _, p := range []int{0, -1, 70000, 99999} {
		if !IsReservedSSHPort(p) {
			t.Errorf("port %d должен быть reserved (вне диапазона)", p)
		}
	}
	// нормальные порты — не reserved
	for _, p := range []int{10000, 22222, 50000, 65535} {
		if IsReservedSSHPort(p) {
			t.Errorf("port %d не должен быть reserved", p)
		}
	}
}

func TestGenSSHPortRangeAndExclusions(t *testing.T) {
	// без занятости: всегда в диапазоне, не reserved
	for i := 0; i < 200; i++ {
		p := GenSSHPort(nil)
		if p == 0 {
			t.Fatal("GenSSHPort вернул 0 без занятости")
		}
		if p < 10000 || p > 65535 {
			t.Errorf("порт %d вне диапазона 10000-65535", p)
		}
		if IsReservedSSHPort(p) {
			t.Errorf("порт %d reserved", p)
		}
	}
}

func TestGenSSHPortRespectsBusy(t *testing.T) {
	// занятые порты не выдаются
	seen := map[int]bool{}
	for i := 0; i < 100; i++ {
		p := GenSSHPort(func(port int) bool {
			// «заняты» все чётные + один конкретный
			return port%2 == 0 || port == 10001
		})
		if p == 0 {
			continue
		}
		if p%2 == 0 {
			t.Errorf("выдан занятый чётный порт %d", p)
		}
		if p == 10001 {
			t.Errorf("выдан занятый порт 10001")
		}
		seen[p] = true
	}
	if len(seen) == 0 {
		t.Fatal("все порты оказались заняты — генератор не нашёл ни одного")
	}
}

func TestGenSSHPortAllBusyReturnsZero(t *testing.T) {
	// все порты «заняты» → 0 (вызывающий оставляет 22)
	if p := GenSSHPort(func(int) bool { return true }); p != 0 {
		t.Errorf("при все-занято ожидался 0, получен %d", p)
	}
}

func TestRestrictedKeyLineFormat(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcd xkit-panel"
	got := RestrictedKeyLine("1.2.3.4", pub)
	want := `from="1.2.3.4",restrict ` + pub
	if got != want {
		t.Errorf("RestrictedKeyLine = %q; want %q", got, want)
	}
	// IP в кавычках (from="…") — проверяем наличие restrict после from=
	if !strings.HasPrefix(got, `from="1.2.3.4",restrict `) {
		t.Errorf("нет from=IP,restrict префикса: %q", got)
	}
}

func TestRestrictedKeyLineEmptyInputs(t *testing.T) {
	pub := "ssh-ed25519 AAAA xkit-panel"
	// пустой IP → голый pubkey (не ломаем установку ключа)
	if got := RestrictedKeyLine("", pub); got != pub {
		t.Errorf("пустой IP: got %q; want %q", got, pub)
	}
	// пустой pubkey → пустая строка
	if got := RestrictedKeyLine("1.2.3.4", ""); got != "" {
		t.Errorf("пустой pubkey: got %q; want empty", got)
	}
}

func TestEnsureRestrictedKeyIdempotent(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcd xkit-panel"
	masterIP := "10.0.0.5"
	restrict := RestrictedKeyLine(masterIP, pub)

	// 1. голый pubkey → заменяется на restrict
	lines := []string{"# comment", pub, "ssh-ed25519 OTHER other"}
	out := EnsureRestrictedKey(masterIP, lines, pub)
	found := false
	for _, l := range out {
		if l == restrict {
			found = true
		}
		if l == pub {
			t.Errorf("голый pubkey остался после EnsureRestrictedKey: %q", out)
		}
	}
	if !found {
		t.Errorf("restrict-строка не добавлена: %q", out)
	}
	// комментарий и чужой ключ сохранены
	hasComment, hasOther := false, false
	for _, l := range out {
		if l == "# comment" {
			hasComment = true
		}
		if l == "ssh-ed25519 OTHER other" {
			hasOther = true
		}
	}
	if !hasComment || !hasOther {
		t.Errorf("чужие строки потеряны: %q", out)
	}

	// 2. уже restrict → без изменений (идемпотентность)
	out2 := EnsureRestrictedKey(masterIP, out, pub)
	if len(out2) != len(out) {
		t.Errorf("идемпотентность нарушена: %d → %d (%q)", len(out), len(out2), out2)
	}
	count := 0
	for _, l := range out2 {
		if l == restrict {
			count++
		}
	}
	if count != 1 {
		t.Errorf("restrict-строка дублирована (%d): %q", count, out2)
	}
}

func TestEnsureRestrictedKeyAddsWhenMissing(t *testing.T) {
	pub := "ssh-ed25519 AAAA xkit-panel"
	masterIP := "1.2.3.4"
	out := EnsureRestrictedKey(masterIP, []string{"ssh-ed25519 OTHER other"}, pub)
	hasRestrict := false
	for _, l := range out {
		if strings.HasSuffix(l, pub) && strings.HasPrefix(l, "from=") {
			hasRestrict = true
		}
	}
	if !hasRestrict {
		t.Errorf("restrict-строка не добавлена при отсутствии: %q", out)
	}
}

func TestHardenScriptsBashSyntax(t *testing.T) {
	bashCheck(t, HardenNodeScript())
	bashCheck(t, InstallRestrictedKeyScript("1.2.3.4", "ssh-ed25519 AAAA xkit-panel"))
	bashCheck(t, ChangeSSHPortScript(22222))
	bashCheck(t, RestoreSSHPortScript())
	bashCheck(t, UFWAllowPortScript(22222))
	bashCheck(t, UFWDelete22Script())
}

func TestInstallRestrictedKeyScriptContainsRestrict(t *testing.T) {
	pub := "ssh-ed25519 AAAA xkit-panel"
	s := InstallRestrictedKeyScript("5.6.7.8", pub)
	// скрипт должен содержать restrict-строку и быть идемпотентным (grep -qF)
	if !strings.Contains(s, `from="5.6.7.8",restrict`) {
		t.Errorf("скрипт не содержит restrict-строку: %s", s)
	}
	if !strings.Contains(s, "grep -qF") {
		t.Errorf("скрипт не идемпотентен (нет grep -qF): %s", s)
	}
}
