package panelupdate

// Тесты валидации бинарника: ELF magic, arch match, exec bit.
// Предотвращает установку wrong-arch или повреждённого бинаря ДО stop сервиса.

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// makeFakeELF создаёт минимальный ELF header для теста.
// class: 2=64bit, machine: 0x3e=x86_64, 0xb7=aarch64
func makeFakeELF(t *testing.T, path string, machine uint16) {
	t.Helper()
	hdr := make([]byte, 64)
	hdr[0] = 0x7f
	hdr[1] = 'E'
	hdr[2] = 'L'
	hdr[3] = 'F'
	hdr[4] = 2 // ELFCLASS64
	hdr[5] = 1 // ELFDATA2LSB
	hdr[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[16:], 3)         // ET_DYN (PIE)
	binary.LittleEndian.PutUint16(hdr[18:], machine)   // e_machine
	binary.LittleEndian.PutUint32(hdr[20:], 1)         // e_version = EV_CURRENT
	if err := os.WriteFile(path, hdr, 0755); err != nil {
		t.Fatal(err)
	}
}

func TestValidateBinaryAcceptsCorrectArch(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "panel")
	makeFakeELF(t, p, 0x3e) // x86_64

	if err := ValidateBinary(p, "linux-64"); err != nil {
		t.Fatalf("должен принять x86_64 ELF для linux-64: %v", err)
	}

	p2 := filepath.Join(d, "panel-arm")
	makeFakeELF(t, p2, 0xb7) // aarch64
	if err := ValidateBinary(p2, "linux-arm64-v8a"); err != nil {
		t.Fatalf("должен принять aarch64 ELF для linux-arm64-v8a: %v", err)
	}
}

func TestValidateBinaryRejectsWrongArch(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "panel")
	makeFakeELF(t, p, 0xb7) // arm64 ELF

	err := ValidateBinary(p, "linux-64")
	if err == nil {
		t.Fatal("должен отклонить arm64 ELF для linux-64 (wrong arch)")
	}
}

func TestValidateBinaryRejectsNonELF(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "notelf")
	if err := os.WriteFile(p, []byte("NOT AN ELF FILE"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBinary(p, "linux-64"); err == nil {
		t.Fatal("должен отклонить не-ELF файл")
	}
}

func TestValidateBinaryRejectsMissing(t *testing.T) {
	if err := ValidateBinary(filepath.Join(t.TempDir(), "absent"), "linux-64"); err == nil {
		t.Fatal("должен отклонить отсутствующий файл")
	}
}
