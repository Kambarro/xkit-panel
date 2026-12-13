// joblock.go — read-only probe for the durable restore lock.
//
// Restore.Apply (restore.go) acquires an exclusive non-blocking flock on
// <dbPath>.restore.lock and holds it for the whole job. That lock is durable:
// it survives a panel restart (the running restore process keeps the fd), while
// the API's in-memory `running` flag does not. The API guard therefore probes
// the lock before allowing a second apply.
//
// RestoreLockHeld is strictly read-only: it opens an EXISTING file O_RDONLY
// (never O_CREATE) and attempts a non-blocking exclusive flock. If that fails,
// another process owns the lock. A missing file or a freely-lockable file means
// no owner → false. It never creates or mutates the lock file.
package restore

import (
	"os"
	"syscall"
)

// RestoreLockHeld reports whether the durable restore lock next to dbPath is
// currently held by any process. Read-only probe — never creates the lock file.
// Returns false when the file is missing (no owner) or freely lockable.
func RestoreLockHeld(dbPath string) bool {
	f, err := os.OpenFile(dbPath+".restore.lock", os.O_RDONLY, 0)
	if err != nil {
		return false // файла нет → владельца нет (probe ничего не создаёт)
	}
	defer f.Close()
	// non-blocking exclusive lock: если не удалось — кто-то держит LOCK_EX.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // отпускаем свою кратковременную заявку
	return false
}
