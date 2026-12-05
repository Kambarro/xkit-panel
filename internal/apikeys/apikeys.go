// Package apikeys — примитивы API-ключей панели, вынесенные из internal/api
// (этап 1.4): маркер префикса, формат имени, per-IP лимитер неудачных попыток
// и constant-time проверка секрета. Логика не зависит от HTTP и БД.
package apikeys

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"regexp"
	"sync"
	"time"
)

// Prefix — маркер API-ключа в Authorization: Bearer.
const Prefix = "xk_"

// NameRe — имя ключа: буквы/цифры/пробел/-_., длиной 1..64.
var NameRe = regexp.MustCompile(`^[A-Za-z0-9 .,_\-]{1,64}$`)

// ---- rate-limit неудачных попыток (per-IP) ----

const (
	failMax     = 10 // 10 неудач/IP за окно
	failWindow  = time.Minute
	failBackoff = 15 * time.Minute
)

type failState struct {
	windowStart time.Time
	count       int
	blockedTill time.Time
	lastSeen    time.Time
}

// Limiter — потокобезопасный счётчик неудачных попыток по IP.
type Limiter struct {
	mu sync.Mutex
	m  map[string]*failState
}

// NewLimiter — пустой лимитер.
func NewLimiter() *Limiter {
	return &Limiter{m: make(map[string]*failState)}
}

// Allow — true если попытка разрешена; иначе retryAfter.
func (l *Limiter) Allow(ip string) (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 1024 {
		for k, st := range l.m {
			if now.Sub(st.lastSeen) > time.Hour {
				delete(l.m, k)
			}
		}
	}
	st := l.m[ip]
	if st == nil {
		st = &failState{windowStart: now}
		l.m[ip] = st
	}
	st.lastSeen = now
	if now.Before(st.blockedTill) {
		return false, st.blockedTill.Sub(now)
	}
	if now.Sub(st.windowStart) >= failWindow {
		st.windowStart = now
		st.count = 0
	}
	st.count++
	if st.count > failMax {
		st.blockedTill = now.Add(failBackoff)
		return false, failBackoff
	}
	return true, 0
}

// VerifySecret — constant-time сверка sha256(секрета) с хешем из БД.
func VerifySecret(secret, wantHex string) bool {
	sum := sha256.Sum256([]byte(secret))
	got := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(wantHex)) == 1
}

// HashSecret — hex(sha256(секрет)) для сохранения в БД.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}