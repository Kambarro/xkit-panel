package store

import (
	"path/filepath"
	"testing"
)

func TestPassportResultRoundTrip(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := st.PassportResult("node-nl-1", "bench"); got != "" {
		t.Fatalf("пустой паспорт: %q", got)
	}
	const report = "CPU: 2 cores\nI/O: 512 MB/s\n"
	if err := st.SavePassportResult("node-nl-1", "bench", report); err != nil {
		t.Fatal(err)
	}
	if got := st.PassportResult("node-nl-1", "bench"); got != report {
		t.Fatalf("отчёт не совпал: %q", got)
	}
	if got := st.PassportResult("node-nl-1", "ipregion"); got != "" {
		t.Fatalf("результаты разных видов смешались: %q", got)
	}
}
