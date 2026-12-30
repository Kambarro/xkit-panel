package nodesapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// A single Xray can keep QUIC / XHTTP transport state between requests.
// Never share it across different outbound snapshots or concurrent checks.
// Keep at most four warm cores on small masters; only two run probes at once.
var cascadeWorkers = cascadePool{limit: 4, ttl: 90 * time.Second}

type cascadePool struct {
	mu      sync.Mutex
	limit   int
	ttl     time.Duration
	workers map[[32]byte]*cascadeWorker
}

type cascadeWorker struct {
	busy    bool
	expires time.Time
	timer   *time.Timer
	dir     string
	process *os.Process
	done    chan struct{}
	retired chan struct{}
}

// CheckCascade runs one stage through exactly the supplied outbound.
// fresh replaces any cached transport session, not the live master Xray.
func CheckCascade(ctx context.Context, ob map[string]any, port int, attempt CascadeAttempt, fresh bool) (time.Duration, error) {
	if attempt.Target < 0 || attempt.Target >= len(cascadeHosts) || ctx.Err() != nil {
		return 0, ErrProbeUnavailable
	}
	raw := cascadeOutbound(ob, port)
	if raw == nil {
		return 0, ErrProbeUnavailable
	}
	// Only the cold retry needs corroboration. A worker speaks over a Unix
	// socket and cannot return a typed resolver error to the panel. Check the
	// same name concurrently; never feed a different IP to the worker.
	if !attempt.Fallback || !fresh {
		return cascadeWorkers.probe(ctx, raw, attempt, fresh)
	}
	ep, _ := tunnel.FlatOutbound(ob)["settings"].(map[string]any)
	host, _ := ep["address"].(string)
	if !camoDomainOK(host) {
		return cascadeWorkers.probe(ctx, raw, attempt, fresh)
	}
	lookup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resolved := make(chan error, 1)
	go func() {
		_, err := net.DefaultResolver.LookupNetIP(lookup, "ip", host)
		resolved <- err
	}()
	d, err := cascadeWorkers.probe(ctx, raw, attempt, fresh)
	if err == nil || errors.Is(err, ErrProbeUnavailable) || ctx.Err() == context.Canceled {
		return d, err
	}
	var dns *net.DNSError
	if e := <-resolved; errors.As(e, &dns) && dns.Name == host && !errors.Is(e, context.Canceled) {
		return 0, ErrCascadeEndpointDNS
	}
	return d, err
}

// ErrCascadeEndpointDNS says only that the master could not resolve the
// tunnel endpoint during a failed check, not that every resolver is down.
var ErrCascadeEndpointDNS = errors.New("cascade endpoint lookup failed")

func (p *cascadePool) probe(ctx context.Context, raw []byte, attempt CascadeAttempt, fresh bool) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	key := sha256.Sum256(raw)
	w := p.acquire(ctx, key, fresh)
	if w == nil {
		return 0, ErrProbeUnavailable
	}
	if w.process == nil && !w.start(raw) {
		p.release(key, w, true)
		return 0, ErrProbeUnavailable
	}
	elapsed, err := attempt.run(ctx, func(c context.Context, target int) (time.Duration, error) {
		conn := w.connect(c, target)
		if conn == nil {
			return 0, ErrProbeUnavailable
		}
		start := time.Now()
		if e := targetHTTPS(c, conn, cascadeHosts[target]); e != nil {
			return 0, e
		}
		return time.Since(start), nil
	})
	// The kernel closes the socket before Wait observes a crashing child.
	if err != nil && !errors.Is(err, ErrProbeUnavailable) && ctx.Err() == nil {
		select {
		case <-w.done:
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
		}
	}
	if w.exited() || ctx.Err() == context.Canceled || errors.Is(err, ErrProbeUnavailable) {
		err = ErrProbeUnavailable
	} else if ctx.Err() != nil {
		err = ctx.Err()
	}
	p.release(key, w, errors.Is(err, ErrProbeUnavailable) || ctx.Err() != nil)
	if err != nil {
		return 0, err
	}
	return elapsed, nil
}

func (p *cascadePool) acquire(ctx context.Context, key [32]byte, fresh bool) *cascadeWorker {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	if p.workers == nil {
		p.workers = make(map[[32]byte]*cascadeWorker)
	}
	var retired <-chan struct{}
	if w := p.workers[key]; w != nil {
		if w.busy {
			return nil
		}
		if w.retired == nil && !fresh && time.Now().Before(w.expires) && !w.exited() {
			w.busy = true
			return w
		}
		retired = p.remove(key)
	} else if len(p.workers) >= p.limit {
		var oldest [32]byte
		var expiry time.Time
		for k, w := range p.workers {
			if !w.busy && w.retired == nil && (expiry.IsZero() || w.expires.Before(expiry)) {
				oldest, expiry = k, w.expires
			}
		}
		if expiry.IsZero() {
			return nil
		}
		retired = p.remove(oldest)
	}
	if retired != nil {
		// A replacement may wait briefly, but never block unrelated probes.
		p.mu.Unlock()
		select {
		case <-retired:
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
		p.mu.Lock()
		if ctx.Err() != nil || p.workers[key] != nil || len(p.workers) >= p.limit {
			return nil
		}
	}
	w := &cascadeWorker{busy: true, expires: time.Now().Add(p.ttl)}
	p.workers[key] = w
	w.timer = time.AfterFunc(p.ttl, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.workers[key] == w && !w.busy {
			p.remove(key)
		}
	})
	return w
}

func (p *cascadePool) release(key [32]byte, w *cascadeWorker, discard bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.busy = false
	if discard || !time.Now().Before(w.expires) {
		p.remove(key)
	}
}

// Called with mu held. A dying process still occupies its slot until Wait.
func (p *cascadePool) remove(key [32]byte) <-chan struct{} {
	w := p.workers[key]
	if w.retired != nil {
		return w.retired
	}
	w.timer.Stop()
	if w.process == nil {
		delete(p.workers, key)
		if w.dir != "" {
			os.RemoveAll(w.dir)
		}
		return nil
	}
	w.retired = make(chan struct{})
	go func() {
		w.process.Kill()
		<-w.done
		os.RemoveAll(w.dir)
		p.mu.Lock()
		delete(p.workers, key)
		close(w.retired)
		p.mu.Unlock()
	}()
	return w.retired
}

func (w *cascadeWorker) exited() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

func (w *cascadeWorker) socket(target int) string { return w.dir + "/" + strconv.Itoa(target) }

func (w *cascadeWorker) start(raw []byte) bool {
	// A private 0700 directory avoids both local proxy access and TCP bind races.
	dir, err := os.MkdirTemp("", "xkit-check-")
	if err != nil {
		return false
	}
	w.dir = dir
	var in []any
	for i, host := range cascadeHosts {
		in = append(in, map[string]any{"listen": w.socket(i), "protocol": "dokodemo-door", "settings": map[string]any{"address": host, "port": 443, "network": "tcp"}})
	}
	config, err := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "inbounds": in, "outbounds": []json.RawMessage{raw}})
	if err != nil {
		return false
	}
	cmd := exec.Command("/usr/local/bin/xray", "run", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(config)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = []string{"GOMEMLIMIT=48MiB", "GOMAXPROCS=1"}
	if cmd.Start() != nil {
		return false
	}
	w.process = cmd.Process
	w.done = make(chan struct{})
	go func() { cmd.Wait(); close(w.done) }()
	return true
}

func (w *cascadeWorker) connect(ctx context.Context, target int) net.Conn {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", w.socket(target))
		if err == nil {
			return conn
		}
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-w.done:
			return nil
		case <-time.After(5 * time.Millisecond):
		}
	}
}
