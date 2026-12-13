package util

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyFileAtomicReplacesAndPreservesOpenReader(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	if err := os.WriteFile(src, []byte("new"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := CopyFileAtomic(src, dst, 0755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "new" {
		t.Fatalf("target %q, %v", data, err)
	}
	b := make([]byte, 3)
	if _, err := old.Read(b); err != nil || string(b) != "old" {
		t.Fatalf("open reader %q, %v", b, err)
	}
}
func TestCopyFileAtomicMissingSourcePreservesTarget(t *testing.T) {
	d := t.TempDir()
	dst := filepath.Join(d, "dst")
	if err := os.WriteFile(dst, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := CopyFileAtomic(filepath.Join(d, "missing"), dst, 0755); err == nil {
		t.Fatal("missing source accepted")
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "old" {
		t.Fatalf("target lost: %q, %v", b, err)
	}
}
