package panelupdate

// Валидация бинарника перед установкой: ELF magic, класс (64-bit), архитектура.
// Предотвращает установку wrong-arch или повреждённого файла ДО stop сервиса.
// Asset names: xkit-panel-linux-64 (amd64) / linux-arm64-v8a (aarch64).

import (
	"debug/elf"
	"fmt"
)

// archMachine — mapping asset-arch → ELF machine type.
var archMachine = map[string]elf.Machine{
	"linux-64":         elf.EM_X86_64,   // 0x3e
	"linux-arm64-v8a":  elf.EM_AARCH64,  // 0xb7
}

// ValidateBinary проверяет что файл — валидный 64-bit ELF нужной архитектуры.
// assetArch: "linux-64" или "linux-arm64-v8a".
func ValidateBinary(path, assetArch string) error {
	want, ok := archMachine[assetArch]
	if !ok {
		return fmt.Errorf("validate: неизвестная архитектура %q", assetArch)
	}
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("validate: не ELF или повреждён: %w", err)
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 {
		return fmt.Errorf("validate: ожидается 64-bit ELF, class=%v", f.Class)
	}
	if f.Machine != want {
		return fmt.Errorf("validate: архитектура %v ≠ ожидаемой %v (%s)",
			f.Machine, want, assetArch)
	}
	return nil
}
