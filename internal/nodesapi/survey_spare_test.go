package nodesapi

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSpareHelperCache(t *testing.T) {
	cmd := exec.Command("python3", "-c", "__name__='test'\n"+surveyNode+`
import io
with tempfile.TemporaryDirectory() as root:
    path = root + '/private'
    data = b'compressed-helper'
    digest = hashlib.sha256(data).hexdigest().encode()
    def fetch(content):
        return cached_helper(path, io.BytesIO(content), len(data), digest)
    assert fetch(data) == fetch(b'') == data
    slot = path + '/helper.gz'
    assert os.listdir(path) == ['helper.gz']
    with open(slot, 'wb') as f:
        f.write(b'x' * len(data))
    try:
        fetch(b'x' * len(data))
        raise AssertionError('accepted bad digest')
    except ValueError:
        pass
    assert fetch(data) == data
    os.rename(slot, root+'/target')
    os.symlink(root+'/target',slot)
    def reject():
        try:
            fetch(data)
            raise AssertionError('unsafe cache accepted')
        except (ValueError, OSError):
            pass
    reject()
    os.unlink(slot)
    os.link(root+'/target', slot)
    reject()
    os.unlink(root+'/target')
    os.chmod(slot, 0o644)
    reject()
    os.chmod(slot, 0o600)
    from types import SimpleNamespace
    fstat = os.fstat
    def wrong_owner(fd):
        info = fstat(fd)
        if stat.S_ISREG(info.st_mode):
            return SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid()+1,
                                   st_nlink=1, st_size=info.st_size)
        return info
    os.fstat = wrong_owner
    reject()
    os.fstat = fstat
    os.unlink(slot)
    os.chmod(path,0o755)
    reject()
    os.rmdir(path)
    os.symlink(root,path)
    reject()
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
}

func TestSpareHelperConcurrent(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "python3", "-c", "__name__='test'\n"+surveyNode+`
from concurrent.futures import ThreadPoolExecutor
with tempfile.TemporaryDirectory() as root:
    path = root + '/private'
    import fcntl
    def assert_locked():
        fd = os.open(path, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise AssertionError('unlocked cache access')
        except BlockingIOError:
            pass
        finally:
            os.close(fd)
    replace, fstat = os.replace, os.fstat
    def publish(*args, **kwargs):
        assert_locked()
        return replace(*args, **kwargs)
    def inspect(fd):
        info = fstat(fd)
        if stat.S_ISREG(info.st_mode):
            assert_locked()
        return info
    os.replace, os.fstat = publish, inspect
    barrier = threading.Barrier(8, timeout=5)
    def fetch(i):
        data = bytes([i]) * 128
        class Stream:
            def read(self, length):
                barrier.wait()  # No directory lock during SSH reads.
                return data
        assert cached_helper(path, Stream(), len(data), hashlib.sha256(data).hexdigest().encode()) == data
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(fetch, range(8)))
    orphan = 'ab' * 16
    keep = [orphan + '.other', 'z' * 32, 'cd' * 16]
    for name in [orphan] + keep:
        fd = os.open(path+'/'+name, os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    os.link(path+'/'+keep[-1], root+'/linked')
    with open(path+'/helper.gz','rb') as f:
        data = f.read()
    assert data in [bytes([i])*128 for i in range(8)]
    assert cached_helper(path, None, len(data), hashlib.sha256(data).hexdigest().encode()) == data
    assert set(os.listdir(path)) == set(keep + ['helper.gz']), os.listdir(path)
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
}

func TestSpareHelperLifecycle(t *testing.T) {
	for _, phase := range []string{"before-ssh-port", "before-start", "before-rule", "kill", "wait", "close", "delete"} {
		t.Run(phase, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "python3", "-c", "__name__='test'\n"+surveyNode+`
from unittest.mock import MagicMock
phase = sys.argv[1]
events = []
def record(event):
    events.append(event)
    if event == phase:
        raise OSError(event)

def rule(tool, op, args):
    record('insert' if op == '-I' else 'delete')

def start(*args, **kwargs):
    record('start')
    if phase == 'before-rule':
        os.close(writer)
    child = MagicMock()
    child.stdout.readline.return_value = b'ready\n'
    child.poll.return_value = None
    child.kill.side_effect = lambda: record('kill')
    child.wait.side_effect = lambda **kw: record('wait')
    return child

subprocess.Popen = start
shutil.which = lambda tool: tool
socket.socket = MagicMock()
socket.socket.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.2', 12345)
HTTPServer = MagicMock()
HTTPServer.return_value.server_port = 8080
HTTPServer.return_value.server_close.side_effect = lambda: record('close')
os.environ['SSH_CONNECTION'] = '127.0.0.1 22345 127.0.0.2 22'
job = dict(master='127.0.0.1', node='127.0.0.2', nonce='test', size=0, exclude=443, ssh=12345 if phase == 'before-ssh-port' else 22,
           inbound=dict(protocol='tcp' if phase == 'close' else 'awg'))
reader, writer = os.pipe()
sys.stdin = os.fdopen(reader)
os.write(writer, json.dumps(job).encode()+b'\n')
with tempfile.TemporaryDirectory() as root:
    cache = cached_helper
    cached_helper = lambda path, *args: cache(root+'/cache', *args)
    if phase != 'close':
        data = gzip.compress(b'test')
        os.write(writer, b'%d %s\n' % (len(data), hashlib.sha256(data).hexdigest().encode()) + data)
    if phase == 'before-start':
        os.close(writer)
    if not phase.startswith('before-'):
        select.select = lambda *args: ([], [], [])
    try:
        result = main()
    except OSError as exc:
        assert str(exc) == phase
    else:
        assert phase.startswith('before-') and result != 0, (phase, events)
    if phase in ('before-ssh-port', 'before-start'):
        assert events == [], events
    elif phase == 'before-rule':
        assert events == ['start', 'kill', 'wait'], events
    else:
        assert events == ['start', 'insert', 'kill', 'wait'] + (['close'] if phase == 'close' else []) + ['delete'], events
`, phase)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v", out, err)
			}
		})
	}
}

func TestIsolatedSpareAWG(t *testing.T) {
	if os.Getenv("XKIT_SURVEY_NETNS") != "yes" {
		t.Skip("requires disposable network")
	}
	links, e := net.Interfaces()
	if e != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not a disposable network")
	}
	dir := t.TempDir()
	st, e := store.Open(filepath.Join(dir, "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	if e := st.UpsertNode(store.Node{ID: "test", Host: "127.0.0.2", SSHPort: 31234, Port: 443, Enabled: true}); e != nil {
		t.Fatal(e)
	}
	ssh := `#!/usr/bin/env python3
import os,sys,subprocess
assert sys.argv[-2]=='root@127.0.0.2'
assert sys.argv[sys.argv.index('-p')+1]=='31234'
assert 'HostKeyAlias=[127.0.0.2]:31234' in sys.argv and 'StrictHostKeyChecking=yes' in sys.argv
os.environ['SSH_CONNECTION']='127.0.0.1 22345 127.0.0.2 31234'
n=0
with subprocess.Popen(['bash','-c',sys.argv[-1]],stdin=subprocess.PIPE) as proc:
    while True:
        data=sys.stdin.buffer.read1(65536)
        if not data: break
        n+=len(data)
        proc.stdin.write(data)
        proc.stdin.flush()
with open(os.environ['COUNT'],'w') as f: f.write(str(n))
sys.exit(proc.returncode)
`
	if e = os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("COUNT", filepath.Join(dir, "bytes"))
	a := New(st)
	live := liveAWGStream(t)
	defer live.Close()
	check := func() {
		t.Helper()
		live.SetDeadline(time.Now().Add(6 * time.Second))
		var b [1]byte
		if _, e := live.Write([]byte{7}); e != nil {
			t.Fatal(e)
		}
		if _, e := live.Read(b[:]); e != nil || b[0] != 7 {
			t.Fatal("stream broken", e)
		}
	}
	check()
	rules := func() string {
		var s string
		for _, tool := range []string{"iptables", "ip6tables"} {
			b, e := exec.Command(tool, "-S", "INPUT").Output()
			if e != nil {
				t.Fatal(e)
			}
			s += string(b)
		}
		return s
	}
	before := rules()
	read := func(path string) int {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		v, e := strconv.Atoi(strings.TrimSpace(string(b)))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	traffic := func() int {
		b, e := os.ReadFile("/proc/net/dev")
		if e != nil {
			t.Fatal(e)
		}
		_, data, ok := strings.Cut(string(b), "lo:")
		if !ok {
			t.Fatal("missing lo")
		}
		v, e := strconv.Atoi(strings.Fields(data)[8])
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	for i, pair := range [][2]string{{"127.0.0.1", "127.0.0.2"}, {"2001:db8:20::1", "2001:db8:20::2"}, {"127.0.0.1", "127.0.0.2"}} {
		start := traffic()
		rtt, e := a.CheckSpareAWG(t.Context(), "test", "127.0.0.2", 443, pair[0], pair[1])
		if e != nil || rtt <= 0 {
			t.Fatal(pair, e, rtt)
		}
		delta := traffic() - start
		sent := read(os.Getenv("COUNT"))
		t.Log(pair, rtt, "lo bytes", delta, "SSH stdin", sent)
		if delta <= 0 || delta > 128<<10 || sent <= 0 || i > 0 && sent > 4096 || rules() != before {
			t.Fatal("traffic or firewall residue")
		}
		check()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, e := a.CheckSpareAWG(ctx, "test", "127.0.0.2", 443, "2001:db8:20::99", "2001:db8:20::2")
		done <- e
	}()
	deadline := time.Now().Add(5 * time.Second)
	for rules() == before && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	active := rules()
	cancel()
	if e := <-done; !errors.Is(e, context.Canceled) || rules() != before || strings.Count(active, "xkit-check-") != 1 || !strings.Contains(active, "-p udp") || strings.Contains(active, "--dport 443 ") {
		t.Fatal("bad cancellation or rule", active, e)
	}
	check()
}
