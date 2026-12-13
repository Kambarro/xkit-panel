package util

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// WriteFileAtomic publishes a complete file in one same-filesystem rename.
// Readers with an open old inode see the complete previous document. File and
// directory sync errors are returned; callers own read-modify-write locking.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomic(path, mode, func(w io.Writer) error { _, err := w.Write(data); return err })
}

// CopyFileAtomic streams a file through the same publish/fsync implementation
// as byte writes, so installers do not carry a second atomic-write algorithm.
func CopyFileAtomic(src, path string, mode os.FileMode) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeFileAtomic(path, mode, func(w io.Writer) error { _, err := io.Copy(w, f); return err })
}

func writeFileAtomic(path string, mode os.FileMode, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".xkit-write-*")
	if err != nil {
		return fmt.Errorf("atomic file staging: %w", err)
	}
	name := f.Name()
	defer os.Remove(name)
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
