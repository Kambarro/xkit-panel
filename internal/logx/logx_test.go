package logx

// logx_test.go — тесты санитайзера и size-ротации.

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSanitizeAttrMasksSensitiveKeys — чувствительные ключи → "***".
func TestSanitizeAttrMasksSensitiveKeys(t *testing.T) {
	cases := []string{"token", "secret", "password", "key", "cookie", "authorization", "api_key", "session", "PASS"}
	for _, key := range cases {
		a := sanitizeAttr(nil, slog.String(key, "super-secret-value"))
		if a.Value.String() != "***" {
			t.Fatalf("ключ %q: ждали ***, получили %q", key, a.Value.String())
		}
	}
	// обычные ключи не трогаются
	a := sanitizeAttr(nil, slog.String("component", "balancer"))
	if a.Value.String() != "balancer" {
		t.Fatalf("обычный ключ: ждали balancer, получили %q", a.Value.String())
	}
}

// TestSanitizerInHandler — секрет не попадает в вывод JSON-обработчика.
func TestSanitizerInHandler(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := slog.NewJSONHandler(f, &slog.HandlerOptions{ReplaceAttr: sanitizeAttr})
	log := slog.New(h).With("component", "api")
	log.Info("login", "token", "xk_1_abc", "user", "admin", "password", "qwerty")
	// read back
	data, _ := os.ReadFile(path)
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatalf("не JSON: %s / %v", data, err)
	}
	if obj["token"] != "***" {
		t.Fatalf("token не замаскирован: %v", obj["token"])
	}
	if obj["password"] != "***" {
		t.Fatalf("password не замаскирован: %v", obj["password"])
	}
	if obj["user"] != "admin" {
		t.Fatalf("user испорчен: %v", obj["user"])
	}
	if obj["component"] != "api" {
		t.Fatalf("component испорчен: %v", obj["component"])
	}
}

// TestRotationBySize — при превышении maxBytes файл ротируется.
func TestRotationBySize(t *testing.T) {
	dir := t.TempDir()
	// maxMB=1 — но мы хотим быстро ротировать; используем 1 байт? min 1 МБ.
	// Вместо этого тестируем rotatingFile напрямую с маленьким maxBytes через
	// ручное создание: newRotatingFile держит минимум 1 МБ, поэтому проверим
	// логику rotateLocked через запись >1 МБ — медленно. Обходим: создаём
	// rotatingFile с maxBytes=100 вручную.
	rf := &rotatingFile{dir: dir, name: "panel.log", path: filepath.Join(dir, "panel.log"),
		maxBytes: 100, keepDays: 7}
	if err := rf.open(); err != nil {
		t.Fatal(err)
	}
	// пишем ~500 байт → должна сработать ротация (>100 за вычетом проверки).
	big := strings.Repeat("x", 250)
	for i := 0; i < 4; i++ {
		rf.Write([]byte(big + "\n"))
	}
	rf.Close()
	// должны быть: текущий panel.log + хотя бы один panel.log.<ts>
	entries, _ := os.ReadDir(dir)
	rotated := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "panel.log.") {
			rotated++
		}
	}
	if rotated == 0 {
		t.Fatalf("ротация не сработала: нет panel.log.* в %s", dir)
	}
}

// TestRotationPruneOld — старые ротации (сверх keepMaxFiles) удаляются.
func TestRotationPruneOld(t *testing.T) {
	dir := t.TempDir()
	rf := &rotatingFile{dir: dir, name: "panel.log", path: filepath.Join(dir, "panel.log"),
		maxBytes: 50, keepDays: 7}
	if err := rf.open(); err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	// искусственно создаём больше keepMaxFiles старых ротаций.
	for i := 0; i < keepMaxFiles+3; i++ {
		// ts в порядке возрастания чтобы проверить удаление старых
		stamp := int64(1700000000 + i*10)
		os.WriteFile(filepath.Join(dir, "panel.log."+itoa(stamp)), []byte("old"), 0600)
	}
	rf.prune()
	entries, _ := os.ReadDir(dir)
	rotated := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "panel.log.") {
			rotated++
		}
	}
	if rotated > keepMaxFiles {
		t.Fatalf("prune оставил %d файлов, ожидалось <= %d", rotated, keepMaxFiles)
	}
}

// TestInitFileFallbackOnError — если каталог нельзя создать — ошибка, глобальный логгер stderr.
func TestInitFileFallbackOnError(t *testing.T) {
	// /proc/cannot — недоступный для записи путь.
	err := InitFile("/proc/xkit-test-logs", 20, 7, "info")
	if err == nil {
		t.Fatal("ожидали ошибку открытия файла в недоступном каталоге")
	}
	// глобальный логгер не должен упасть — Component работает.
	Component("test").Info("fallback ok")
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
