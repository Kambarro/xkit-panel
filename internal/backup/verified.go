package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/kambarro/xkit-panel/internal/util"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// The installed panel supplies the same read-only preflight used for restore.
func (m *Manager) SetVerifier(fn func(string) error) { m.verify = fn }

func archiveName(name string) bool {
	return filepath.IsLocal(name) && filepath.Base(name) == name && !strings.ContainsAny(name, `\`) && strings.HasPrefix(name, "xkit-panel-backup-") && strings.HasSuffix(name, ".tar.gz")
}

func OpenArchive(dir, name string) (*os.File, error) {
	if !archiveName(name) {
		return nil, errors.New("недопустимое имя копии")
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if st, e := f.Stat(); e != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("нужен обычный файл")
	}
	return f, nil
}

func digest(f *os.File) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Avoid hashing large files on every dashboard refresh. Changes to file contents,
// inode or permissions invalidate the cache, even with a restored mtime.
type stamp struct {
	ino     uint64
	changed syscall.Timespec
	sum     string
}
type inspection struct {
	stamp
	verified  bool
	encrypted any
}
type receipts struct {
	sync.Mutex
	cache map[string]inspection
}

func (m *Manager) receipt(name string) string { return filepath.Join(m.dir, "."+name+".checked") }
func (m *Manager) inspect(name string, info os.FileInfo) (bool, any) {
	want, err := os.ReadFile(m.receipt(name))
	if err != nil || len(want) != 64 {
		want = nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	key := stamp{st.Ino, st.Ctim, string(want)}
	c := &m.receipts
	c.Lock()
	defer c.Unlock()
	if cached, ok := c.cache[name]; ok && cached.stamp == key {
		return cached.verified, cached.encrypted
	}
	f, err := OpenArchive(m.dir, name)
	if err != nil {
		return false, nil
	}
	defer f.Close()
	// Probe the envelope, never the filename. A damaged header is unknown.
	item := inspection{stamp: key}
	_, err = unlockReader(io.NewSectionReader(f, 0, info.Size()), "")
	switch {
	case errors.Is(err, ErrPassword):
		item.encrypted = true
	case err == nil:
		item.encrypted = false
	}
	if want != nil && item.encrypted != nil {
		got, e := digest(f)
		if e != nil {
			return false, item.encrypted
		}
		item.verified = got == key.sum
	}
	if c.cache == nil {
		c.cache = map[string]inspection{}
	}
	c.cache[name] = item
	return item.verified, item.encrypted
}

// Manual preflight is performed on a private copy. Bind the result only to
// the exact bytes that were checked, not to a potentially reused filename.
func (m *Manager) RecordCheck(name, sum string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, err := OpenArchive(m.dir, name)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := digest(f)
	if err != nil || sum != got {
		return errors.New("файл изменился во время проверки")
	}
	return util.WriteFileAtomic(m.receipt(name), []byte(got), 0600)
}

// Revoke only the stamp of the exact archive that failed validation.
func (m *Manager) RevokeCheck(name, sum string) error {
	if !archiveName(name) || len(sum) != 64 {
		return os.ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stamp, err := os.ReadFile(m.receipt(name))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if string(stamp) == sum {
		return os.Remove(m.receipt(name))
	}
	return nil
}
func (m *Manager) LastVerified() int64 {
	for _, item := range m.List() {
		if item["verified"] == true {
			return item["time"].(int64)
		}
	}
	return 0
}

func (m *Manager) publish(tmp, name string) error {
	f, err := os.Open(tmp)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > maxArchive || st.Size() == 0 {
		return errors.New("пустой архив или превышен лимит восстановления (128 МБ)")
	}
	if err = f.Sync(); err != nil {
		return err
	}
	sum, err := digest(f)
	if err != nil {
		return err
	}
	path := filepath.Join(m.dir, name)
	if err = os.Link(tmp, path); err != nil {
		return err
	}
	if err = util.WriteFileAtomic(m.receipt(name), []byte(sum), 0600); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
func (m *Manager) HasVerifier() bool { return m.verify != nil }
func FileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return digest(f)
}
