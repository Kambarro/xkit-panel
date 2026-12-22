package api

// Страж ИНВАРИАНТА деплоя: XRAY_PIN в install.sh == xrayPinnedVersion в Go.
// Разъезд = панель и бинарь xray на разных protobuf-схемах → ReplaceRules
// «invalid wire-format» (живой баг 2026-11-26). Соответствие go.mod проверяется
// с ревизией тега, а не только по общему префиксу псевдоверсии.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestXrayPinInvariant(t *testing.T) {
	data, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatalf("install.sh: %v", err)
	}
	m := regexp.MustCompile(`XRAY_PIN="([0-9]+\.[0-9]+\.[0-9]+)"`).FindSubmatch(data)
	if m == nil {
		t.Fatal("install.sh: XRAY_PIN не найден (latest запрещён — инвариант go.mod ↔ бинарь)")
	}
	// Published tag, Go pseudo-version and downloaded executables form one release.
	const tag = "26.12.22"
	const rev = "v1.260327.1-0.20261222153708-cb0b20ee851d"
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if xrayPinnedVersion != tag || !strings.Contains(string(mod), "\tgithub.com/xtls/xray-core "+rev+"\n") {
		t.Errorf("expected Xray %s and xray-core %s", tag, rev)
	}
	install := string(data)
	for _, sum := range []string{"70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e", "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6"} {
		if !strings.Contains(install, sum) {
			t.Error("missing Xray release digest")
		}
	}
	verify, extract := strings.Index(install, `sha256sum "$TMP/xray.zip"`), strings.Index(install, `unzip -o -q "$TMP/xray.zip"`)
	if verify < 0 || verify >= extract {
		t.Error("verify Xray archive before extraction")
	}
	if strings.Contains(install, `"$TMP/xray" version`) {
		t.Error("TMP may be mounted noexec: do not run Xray there")
	}
	for _, step := range []string{
		`unzip -o -q "$TMP/xray.zip"`, `mktemp "$INSTALL_DIR/.xray.`,
		`install -m755 "$TMP/xray" "$candidate"`, `"$candidate" version`,
		`[[ "$XRAY_VER" == "$XRAY_PIN" ]]`, `mv -fT "$candidate" "$INSTALL_DIR/xray"`,
	} {
		var ok bool
		if _, install, ok = strings.Cut(install, step); !ok {
			t.Fatalf("Xray staging step missing or out of order: %s", step)
		}
	}
	if string(m[1]) != xrayPinnedVersion {
		t.Fatalf("install.sh XRAY_PIN=%s != xrayPinnedVersion=%s — синхронизируй ОБА + go.mod xray-core", m[1], xrayPinnedVersion)
	}
}
