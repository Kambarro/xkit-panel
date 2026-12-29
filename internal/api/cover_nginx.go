package api

import (
	"bytes"
	"context"
	"crypto/md5" // dpkg's local Conffiles format, not a signature
	"crypto/sha256"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const coverDir = "/etc/nginx/conf.d"
const coverPrefix = coverDir + "/xkit-cover-"
const coverMark = "# XKIT cover v1 "

var coverID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var coverMaster = regexp.MustCompile(`^nginx: master process (?:/usr/sbin/)?nginx(?: -c /etc/nginx/nginx\.conf)?$`)

func coverFilesPresent() bool {
	entries, err := os.ReadDir(coverDir)
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "xkit-cover-") && strings.HasSuffix(entry.Name(), ".conf") {
			return true
		}
	}
	return false
}

func coverPath(port int) string { return coverPrefix + strconv.Itoa(port) + ".conf" }
func coverPort(p int) bool {
	return p > 0 && p <= 65535 && p != 22 && p != 80 && p != 443 && p != 8080 && p != 8081 && p != 62789
}

// A wildcard cannot be added by graceful reload over 127.0.0.1:8443.
// Bind only a unique server address. Never guess between multiple uplinks.
func coverAddress() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var public, private []string
	for _, a := range addrs {
		ip, _, e := net.ParseCIDR(a.String())
		if e != nil || ip.To4() == nil || !ip.IsGlobalUnicast() {
			continue
		}
		if ip.IsPrivate() {
			private = append(private, ip.String())
		} else {
			public = append(public, ip.String())
		}
	}
	if len(public) == 0 {
		public = private
	}
	if len(public) != 1 {
		return ""
	}
	return public[0]
}

// Follow the same directory swap as CamoUpload without editing another vhost.
// No proxy, includes, redirects to the panel, or links out of the web root.
func coverConfig(domain, addr string, port int, owner string) string {
	return fmt.Sprintf(coverMark+`%s
server {
    listen %s:%d ssl bind default_server;
    server_name %s;
    ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/%s/privkey.pem;
    disable_symlinks on;
    set $site /var/www/camo;
    if (-f /var/www/camo-custom/index.html) { set $site /var/www/camo-custom; }
    root $site;
    index index.html;
    location ~* "^/(api|sub|s[0-9a-f]{12}|[0-9a-f]{16})(/|$)" { return 404; }
    location ~ /\. { return 404; }
    location / { try_files $uri $uri/ =404; }
}
`, owner, addr, port, domain, domain, domain)
}

type coverLayout struct {
	addr         string
	files        map[string]string
	owners       map[int]string
	latest       time.Time
	legacy, dual bool
}

func coverSafeDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir() && st.Mode().Perm()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == 0
}

// Do not arm a new listener while the camo directory swap is incomplete.
func coverRootMatches(conf string) bool {
	const custom = "/var/www/camo-custom"
	root := "/var/www/camo"
	if _, e := os.Lstat(custom); !os.IsNotExist(e) {
		if !coverSafeDir(custom) {
			return false
		}
		if _, e := os.Lstat(custom + "/index.html"); !os.IsNotExist(e) {
			root = custom
		}
	}
	if !strings.Contains(conf, "root "+root+";") || !coverSafeDir("/var/www") || !coverSafeDir(root) {
		return false
	}
	st, e := os.Lstat(root + "/index.html")
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return false
	}
	stat := st.Sys().(*syscall.Stat_t)
	return stat.Uid == 0 && stat.Nlink == 1
}

// Reconstruct nginx.org's *entire* include order without running nginx -T on
// inspection (it can create logs). No unrelated pending site may ride a reload.
func coverFiles(ctx context.Context, domain, conf string) *coverLayout {
	if os.Geteuid() != 0 || !coverSafeDir("/etc/nginx") || !coverSafeDir(coverDir) {
		return nil
	}
	entries, e := os.ReadDir(coverDir)
	if e != nil {
		return nil
	}
	pkg, e := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Conffiles}", "nginx").Output()
	if e != nil {
		return nil
	}
	stock := map[string]string{}
	for line := range strings.Lines(string(pkg)) {
		if f := strings.Fields(line); len(f) == 2 {
			stock[f[0]] = f[1]
		}
	}
	c := &coverLayout{addr: coverAddress(), files: map[string]string{}, owners: map[int]string{}, legacy: strings.Contains(conf, "    listen 8443 ssl;\n")}
	paths := []string{"/etc/nginx/nginx.conf", "/etc/nginx/mime.types"}
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".conf") {
			paths = append(paths, coverDir+"/"+ent.Name())
		}
	}
	used := map[string]bool{}
	for _, p := range paths {
		data, mode, err := panelNginxFile(p)
		if err != nil {
			return nil
		}
		st, e := os.Lstat(p)
		if e != nil {
			return nil
		}
		ts := st.Sys().(*syscall.Stat_t).Ctim
		if changed := time.Unix(ts.Unix()); changed.After(c.latest) {
			c.latest = changed
		}
		switch p {
		case nginxConfPath:
			if data != conf {
				return nil
			}
		case "/etc/nginx/nginx.conf", "/etc/nginx/mime.types", coverDir + "/default.conf":
			if stock[p] != fmt.Sprintf("%x", md5.Sum([]byte(data))) {
				return nil
			}
		default:
			port, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(p, coverPrefix), ".conf"))
			first, _, _ := strings.Cut(data, "\n")
			id := strings.TrimPrefix(first, coverMark)
			if err != nil || !coverPort(port) || p != coverPath(port) || mode != 0600 || !coverID.MatchString(id) || used[id] || c.addr == "" || c.legacy && port == 8443 || data != coverConfig(domain, c.addr, port, id) {
				return nil
			}
			c.owners[port] = id
			used[id] = true
		}
		c.files[p] = data
	}
	c.dual = strings.Contains(conf, "    listen [::]:80;") || bytes.Contains(webConfWithoutComments([]byte(c.files[coverDir+"/default.conf"])), []byte("[::]:80"))
	if c.files[nginxConfPath] != conf {
		return nil
	}
	return c
}

func (c *coverLayout) dump() string {
	var b strings.Builder
	for _, p := range []string{"/etc/nginx/nginx.conf", "/etc/nginx/mime.types", coverDir + "/default.conf"} {
		if data, ok := c.files[p]; ok {
			fmt.Fprintf(&b, "# configuration file %s:\n%s\n", p, data)
		}
	}
	var paths []string
	for p := range c.files {
		if strings.HasPrefix(p, coverPrefix) {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	for _, p := range append(paths, nginxConfPath) {
		fmt.Fprintf(&b, "# configuration file %s:\n%s\n", p, c.files[p])
	}
	return b.String()
}

func (c *coverLayout) sockets(ctx context.Context, pid string, port int) bool {
	expected := map[string]bool{"0.0.0.0:80": true, "127.0.0.1:8081": true}
	if c.dual {
		expected["[::]:80"] = true
	}
	if c.legacy {
		expected["0.0.0.0:8443"] = true
	} else {
		expected["127.0.0.1:8443"] = true
	}
	for p := range c.owners {
		expected[c.addr+":"+strconv.Itoa(p)] = true
	}
	marker := `("nginx",pid=` + pid + `,`
	rows, err := exec.CommandContext(ctx, "ss", "-Hlnptu").Output()
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(rows)) {
		f := strings.Fields(line)
		if len(f) < 6 {
			return false
		}
		if strings.Contains(line, marker) {
			if f[0] != "tcp" || !expected[f[4]] {
				return false
			}
			delete(expected, f[4])
			continue
		}
		if f[0] == "tcp" {
			_, pn, err := net.SplitHostPort(f[4])
			if err != nil {
				return false
			}
			p, e := strconv.Atoi(pn)
			if e != nil || p == port || p == 8443 || p == 8081 || p == 80 || c.owners[p] != "" {
				return false
			}
		}
	}
	unixRows, err := exec.CommandContext(ctx, "ss", "-Hlxnp").Output()
	return len(expected) == 0 && err == nil && !bytes.Contains(unixRows, []byte(marker))
}

func coverPID() string {
	b, err := os.ReadFile("/run/nginx.pid")
	if err != nil {
		return ""
	}
	pid := strings.TrimSpace(string(b))
	n, err := strconv.Atoi(pid)
	if err != nil || n <= 1 || pid != strconv.Itoa(n) {
		return ""
	}
	proc := "/proc/" + pid
	for _, p := range [][2]string{{"/exe", "/usr/sbin/nginx"}, {"/root", "/"}, {"/root/etc/nginx", "/etc/nginx"}, {"/root/var/www", "/var/www"}, {"/ns/net", "/proc/self/ns/net"}} {
		a, e := os.Stat(proc + p[0])
		b, f := os.Stat(p[1])
		if e != nil || f != nil || !os.SameFile(a, b) {
			return ""
		}
	}
	args, e := os.ReadFile(proc + "/cmdline")
	if e != nil || !coverMaster.Match(bytes.TrimRight(args, "\x00")) {
		return ""
	}
	return pid
}

// A valid on-disk template can still be a pending edit. Reject newer files
// and mixed generations. Linux exports starttime in USER_HZ (100 Hz).
func coverWorkers(pid string, latest time.Time) string {
	b, err := os.ReadFile("/proc/" + pid + "/task/" + pid + "/children")
	if err != nil {
		return ""
	}
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &now) != nil {
		return ""
	}
	boot := time.Now().Add(-time.Duration(now.Nano()))
	for _, child := range strings.Fields(string(b)) {
		path := "/proc/" + child
		args, e := os.ReadFile(path + "/cmdline")
		if e != nil || strings.TrimRight(string(args), "\x00") != "nginx: worker process" {
			return ""
		}
		data, e := os.ReadFile(path + "/stat")
		fields := strings.Fields(string(data))
		if e != nil || len(fields) < 22 {
			return ""
		}
		start, e := strconv.ParseInt(fields[21], 10, 64)
		if e != nil || boot.Add(time.Duration(start+1)*10*time.Millisecond).Before(latest) {
			return ""
		}
	}
	return strings.TrimSpace(string(b))
}

type coverSnapshot struct {
	*coverLayout
	w          *webSite
	generation string
}

func (s *Server) coverSnapshot(ctx context.Context, port int) *coverSnapshot {
	if !coverPort(port) || net.ParseIP(s.domain) != nil {
		return nil
	}
	w := s.webPanel()
	if w == nil || !coverRootMatches(w.conf) || s.webContent(w) == nil {
		return nil
	}
	c := coverFiles(ctx, s.domain, w.conf)
	if c == nil || (w.conf != w.next || c.addr == "") && !(c.legacy && port == 8443) {
		return nil
	}
	w.pid = coverPID()
	if w.pid == "" {
		return nil
	}
	gen := coverWorkers(w.pid, c.latest)
	if gen == "" || !c.sockets(ctx, w.pid, port) || w.probe(ctx, s.domain, "8443") != siteOK || w.probe(ctx, s.domain, "8081") != siteOK {
		return nil
	}
	if c.legacy && w.probeAddress(ctx, s.domain, "127.0.0.2", "8443", s.domain) != siteOK {
		return nil
	}
	for p := range c.owners {
		if w.probeAddress(ctx, s.domain, c.addr, strconv.Itoa(p), s.domain) != siteOK || w.probeAddress(ctx, s.domain, c.addr, strconv.Itoa(p), "other.invalid") != siteOK {
			return nil
		}
	}
	again := coverFiles(ctx, s.domain, w.conf)
	if again == nil || again.addr != c.addr || !maps.Equal(again.files, c.files) || coverPID() != w.pid || gen != coverWorkers(w.pid, again.latest) || ctx.Err() != nil {
		return nil
	}
	w.other = sha256.Sum256([]byte(c.dump()))
	return &coverSnapshot{c, w, gen}
}

func (c *coverSnapshot) state(port int) (string, string) {
	if c == nil {
		return "unknown", ""
	}
	if c.legacy && port == 8443 {
		return "legacy", c.w.stamp("legacy")
	}
	if c.owners[port] != "" {
		return "ready", fmt.Sprintf("%x", sha256.Sum256([]byte(c.files[coverPath(port)])))
	}
	return "absent", c.w.stamp(fmt.Sprintf("%s:%d", c.addr, port))
}

func (s *Server) inspectCoverNginx(ctx context.Context, port int) (state, stamp string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.coverSnapshot(ctx, port).state(port)
}

func (s *Server) coverNginxOwner(port int) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if c := s.coverSnapshot(ctx, port); c != nil {
		return c.owners[port]
	}
	return ""
}
