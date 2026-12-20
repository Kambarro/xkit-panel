package nodesapi

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func TestCamoRepairDiagnostics(t *testing.T) {
	for _, tc := range []struct{ name, stderr, exit, want string }{
		{"renewal", "CAMO_ERROR конфликт: другие настройки продления сертификата", "1", "другие настройки продления"},
		{"cli", "CAMO_ERROR конфликт: нестандартные настройки certbot", "1", "настройки certbot"},
		{"site-race", "CAMO_ERROR изменились файлы сайта", "1", "изменились файлы сайта"},
		{"foreign", "CAMO_ERROR конфликт: TCP 443 занят другой службой", "1", "TCP 443"},
		{"local-tls", "CAMO_ERROR nginx не слушает TCP 8443", "1", "TCP 8443"},
		{"real-conflict", "CAMO_ERROR конфликт: нестандартная конфигурация REALITY ноды", "1", "конфигурация REALITY"},
		{"secret", "CAMO_ERROR конфликт: нестандартные настройки certbot <secret>", "1", "не подтвердила"},
		{"noisy", strings.Repeat("<secret>", 300) + "\nCAMO_ERROR конфликт: нестандартные настройки certbot", "1", "не подтвердила"},
		{"ssh", "CAMO_ERROR конфликт: нестандартные настройки certbot", "255", "SSH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "sh", "-ec", `read -r size; printf '%s\n' "$1" >&2; exit "$2"`, "fixture", tc.stderr, tc.exit)
			err := camoConfirm(t.Context(), cmd, nil, func(context.Context, string) error { t.Fatal("verified after refusal"); return nil })
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "<secret>") {
				t.Fatalf("refusal: %v", err)
			}
		})
	}
}

func TestCamoScriptDiagnostic(t *testing.T) {
	// The invalid name is rejected before the program touches any service path.
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-c", camoWebProgram, "127.0.0.1", "check")
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || len(out) != 0 || string(exit.Stderr) != "CAMO_ERROR нужен DNS-домен ноды, не IP\n" {
		t.Fatalf("unframed diagnostic: %v", err)
	}
	var reason interface{ CamoCode() string }
	if !errors.As(camoRefusal(t.Context(), exit, exit.Stderr), &reason) || reason.CamoCode() != "domain" {
		t.Fatal("check diagnostic not decoded")
	}
}

func TestSiteVoteReportsRollbackFailure(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "sh", "-ec", `read -r size; printf 'CAMO_VERIFY %064d\n' 0; read -r vote || :; echo 'CAMO_ERROR откат Xray ноды не подтверждён' >&2; exit 1`)
	err := camoConfirm(t.Context(), cmd, nil, func(context.Context, string) error { return errors.New("wrong page") })
	if err == nil || !strings.Contains(err.Error(), "wrong page") || !strings.Contains(err.Error(), "откат Xray") {
		t.Fatal(err)
	}
}

func TestCamoRepairAfterCommitRefusal(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "sh", "-ec", `read -r size; printf 'CAMO_VERIFY %064d\n' 0; read -r decision; test "$decision" = commit; echo 'CAMO_ERROR изменились настройки продления сертификата' >&2; exit 1`)
	err := camoConfirm(t.Context(), cmd, nil, func(context.Context, string) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "продления") || !strings.Contains(err.Error(), "не подтверждён") {
		t.Fatal(err)
	}
}
