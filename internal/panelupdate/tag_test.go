package panelupdate

// Тесты валидации тегов и каналов обновления.
// main: X.Y.Z (stable), dev: X.Y.Z-dev.N (prerelease).
// Защита от shell injection: только цифры, точки, дефисы.

import "testing"

func TestValidTagStable(t *testing.T) {
	cases := []string{"8.0.0", "1.2.3", "26.11.9", "0.0.1"}
	for _, tag := range cases {
		if !ValidTag(tag, "main") {
			t.Errorf("ValidTag(%q, main) = false, want true", tag)
		}
	}
}

func TestValidTagDev(t *testing.T) {
	cases := []string{"8.0.0-dev.1", "1.2.3-dev.10", "26.11.9-dev.99"}
	for _, tag := range cases {
		if !ValidTag(tag, "dev") {
			t.Errorf("ValidTag(%q, dev) = false, want true", tag)
		}
	}
}

func TestValidTagRejectsDevForMain(t *testing.T) {
	if ValidTag("8.0.0-dev.1", "main") {
		t.Error("dev tag должен быть отклонён для main канала")
	}
}

func TestValidTagRejectsStableForDev(t *testing.T) {
	if ValidTag("8.0.0", "dev") {
		t.Error("stable tag должен быть отклонён для dev канала (dev требует -dev.N)")
	}
}

func TestValidTagRejectsInjection(t *testing.T) {
	bad := []string{
		"8.0.0; rm -rf /",
		"8.0.0$(whoami)",
		"8.0.0`id`",
		"8.0.0\nmalicious",
		"8.0.0 | cat",
		"'; DROP TABLE--",
		"../../etc/passwd",
		"",
		"v",
	}
	for _, tag := range bad {
		if ValidTag(tag, "main") {
			t.Errorf("ValidTag(%q, main) = true, want false (injection)", tag)
		}
		if ValidTag(tag, "dev") {
			t.Errorf("ValidTag(%q, dev) = true, want false (injection)", tag)
		}
	}
}

func TestValidChannel(t *testing.T) {
	if !ValidChannel("main") {
		t.Error("main должен быть валидным каналом")
	}
	if !ValidChannel("dev") {
		t.Error("dev должен быть валидным каналом")
	}
	if ValidChannel("xray") || ValidChannel("") || ValidChannel("latest") {
		t.Error("только main|dev — остальное должно быть отклонено")
	}
}

func TestChannelForTag(t *testing.T) {
	if c := ChannelForTag("8.0.0"); c != "main" {
		t.Errorf("ChannelForTag(8.0.0) = %q, want main", c)
	}
	if c := ChannelForTag("8.0.0-dev.1"); c != "dev" {
		t.Errorf("ChannelForTag(8.0.0-dev.1) = %q, want dev", c)
	}
}
