package sysinfo

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// StorageUsage reports allocated bytes, never filenames.
type StorageUsage struct {
	Total     int64 `json:"total"`
	Used      int64 `json:"used"`
	Reserved  int64 `json:"reserved"`
	Available int64 `json:"available"`
	Jobs      int64 `json:"jobs"`
	Temp      int64 `json:"temp"`
	Binaries  int64 `json:"binaries"`
	Baseline  int64 `json:"baseline"`
	Backups   int64 `json:"backups"`
	Database  int64 `json:"database"`
	Logs      int64 `json:"logs"`
	Partial   bool  `json:"partial"`
}

func rootStorage() StorageUsage {
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) != nil || st.Bavail > st.Bfree || st.Bfree > st.Blocks || st.Bsize <= 0 {
		return StorageUsage{Partial: true}
	}
	return StorageUsage{
		Total:     int64(st.Blocks) * st.Bsize,
		Used:      int64(st.Blocks-st.Bfree) * st.Bsize,
		Reserved:  int64(st.Bfree-st.Bavail) * st.Bsize,
		Available: int64(st.Bavail) * st.Bsize,
	}
}

// MeasureStorage measures the root filesystem and XKIT data without modifying files.
func MeasureStorage(ctx context.Context, dbPath, backupDir, binPath, tempDir string) StorageUsage {
	u := rootStorage()
	s := storageScan{ctx: ctx, left: 50000, seen: make(map[[2]uint64]bool)}
	if dbPath != "" {
		dir := filepath.Dir(dbPath)
		for _, suffix := range []string{"", "-wal", "-shm"} {
			u.Database += s.file(dbPath + suffix)
		}
		u.Jobs = s.tree(filepath.Join(dir, "update-jobs"), nil)
		u.Baseline = s.tree(filepath.Join(dir, "stable-baseline"), nil)
		u.Logs = s.tree(filepath.Join(dir, "logs"), panelLog)
	}
	u.Backups = s.tree(backupDir, nil)
	if binPath != "" {
		name := filepath.Base(binPath)
		u.Binaries = s.tree(filepath.Dir(binPath), &storageFilter{match: func(n string) bool {
			suffix, ok := strings.CutPrefix(n, name)
			return ok && binarySuffix.MatchString(suffix)
		}})
	}
	u.Temp = s.tree(tempDir, updateTemp)
	u.Logs += s.tree("/var/log", xkitLog)
	u.Partial = u.Partial || s.partial || ctx.Err() != nil
	return u
}

type storageFilter struct {
	match func(string) bool
	dirs  bool
}

var binarySuffix = regexp.MustCompile(`^\.(bak|prev)([.-][0-9]+)?$`)
var panelLog = &storageFilter{match: regexp.MustCompile(`^panel\.log(\.[0-9]+)?(\.gz)?$`).MatchString}
var updateTemp = &storageFilter{match: regexp.MustCompile(`^xkit-panel-update-[0-9]+$`).MatchString, dirs: true}
var xkitLog = &storageFilter{match: regexp.MustCompile(`^xkit(-[a-zA-Z0-9_-]+)?\.log(\.[0-9]+)?(\.gz)?$`).MatchString}

type storageScan struct {
	ctx     context.Context
	left    int
	partial bool
	seen    map[[2]uint64]bool
}

func (s *storageScan) allocated(st *unix.Stat_t) int64 {
	key := [2]uint64{st.Dev, st.Ino}
	if s.seen[key] {
		return 0
	}
	s.seen[key] = true
	return st.Blocks * 512
}

// Open each component relative to a pinned directory, including parents of configured paths.
func (s *storageScan) dir(path string) *os.File {
	if s.left <= 0 {
		s.partial = true
		return nil
	}
	if path == "" || s.ctx.Err() != nil {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		s.partial = true
		return nil
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err == nil {
		for part := range strings.SplitSeq(strings.TrimPrefix(abs, "/"), "/") {
			if part == "" {
				continue
			}
			next, e := unix.Openat(fd, part, dirFlags, 0)
			unix.Close(fd)
			fd, err = next, e
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		if err != unix.ENOENT {
			s.partial = true
		}
		return nil
	}
	return os.NewFile(uintptr(fd), abs)
}

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW

func (s *storageScan) file(path string) int64 {
	dir := s.dir(filepath.Dir(path))
	if dir == nil {
		return 0
	}
	defer dir.Close()
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), filepath.Base(path), &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if err != unix.ENOENT {
			s.partial = true
		}
		return 0
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0
	}
	return s.allocated(&st)
}

func (s *storageScan) tree(path string, filter *storageFilter) int64 {
	dir := s.dir(path)
	if dir == nil {
		return 0
	}
	defer dir.Close()
	return s.walk(dir, filter, 0)
}

func (s *storageScan) walk(dir *os.File, filter *storageFilter, depth int) (total int64) {
	fd := int(dir.Fd())
	if filter == nil {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			s.partial = true
			return 0
		}
		total = s.allocated(&st)
	}
	for s.ctx.Err() == nil {
		names, err := dir.Readdirnames(128)
		for _, name := range names {
			if s.left == 0 || s.ctx.Err() != nil {
				s.partial = true
				return total
			}
			s.left--
			if filter != nil && !filter.match(name) {
				continue
			}
			var st unix.Stat_t
			if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
				s.partial = true
				continue
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFREG:
				if filter == nil || !filter.dirs {
					total += s.allocated(&st)
				}
			case unix.S_IFDIR:
				if filter != nil && !filter.dirs {
					continue
				}
				if depth >= 32 {
					s.partial = true
					continue
				}
				child, e := unix.Openat(fd, name, dirFlags, 0)
				if e != nil {
					s.partial = true
					continue
				}
				f := os.NewFile(uintptr(child), name)
				total += s.walk(f, nil, depth+1)
				f.Close()
			}
		}
		if err != nil {
			if err != io.EOF {
				s.partial = true
			}
			break
		}
	}
	return total
}
